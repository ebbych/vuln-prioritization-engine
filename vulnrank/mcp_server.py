"""vulnrank as an MCP server, so an AI agent can ask "what should we patch first?".

It speaks the Model Context Protocol over stdio (newline-delimited JSON-RPC 2.0) with the initialize
handshake, and needs nothing beyond vulnrank itself. Every tool is read-only: the server ranks and
explains, and never changes anything.

    python -m vulnrank.mcp_server --inventory inventory.yaml --findings findings.csv

Only protocol messages may be written to stdout, so diagnostics go to stderr.
"""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import TIERS, load_findings, load_inventory, prioritize
from .sources import Sources

PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
SOURCE = {"tool": "vulnrank", "kind": "internal analysis tool",
          "built_from": ["CISA KEV catalog", "FIRST EPSS", "CVE records with CISA SSVC data", "your asset inventory"],
          "note": "A finding with confirmed=false is a product-name match only. Check the version before acting. "
                  "confirmed=true means the version was confirmed by a scanner; 'match' says whether the "
                  "conditions the exploit needs were also checked on that asset."}


def _obj(properties=None, required=()):
    return {"type": "object", "properties": properties or {}, "required": list(required), "additionalProperties": False}


TOOLS = [
    {"name": "vulnrank_summary",
     "description": "Counts of vulnerability findings in each priority tier (Act, Attend, Track*, Track), "
                    "and any data gaps in this run. Read-only.",
     "inputSchema": _obj()},
    {"name": "vulnrank_top",
     "description": "The highest-priority vulnerability findings, most urgent first, each with its tier, "
                    "due date, owner and the reasons for the tier. Read-only.",
     "inputSchema": _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
                          "tier": {"type": "string", "enum": list(TIERS)}})},
    {"name": "vulnrank_asset",
     "description": "Every vulnerability finding on one asset, by its inventory name, with exposure and "
                    "criticality. Use it to judge how exposed a host in an alert is. Read-only.",
     "inputSchema": _obj({"asset": {"type": "string"}}, ["asset"])},
    {"name": "vulnrank_cve",
     "description": "Which assets a CVE affects in this environment and how urgent it is on each. Read-only.",
     "inputSchema": _obj({"cve": {"type": "string", "description": "e.g. CVE-2024-3400"}}, ["cve"])},
]


class VulnrankServer:
    def __init__(self, inventory, findings=None, cache=".vulnrank_cache", since_days=30, sources=None):
        self.inventory_path, self.findings_path, self.since_days = inventory, findings, since_days
        self.sources = sources or Sources(cache)
        self._ranked = None

    def ranked(self):
        if self._ranked is None:
            inventory = load_inventory(self.inventory_path)
            scanner = load_findings(self.findings_path) if self.findings_path else None
            self._ranked = prioritize(inventory, self.sources, scanner, self.since_days)
        return self._ranked

    @staticmethod
    def _brief(f) -> dict:
        d = f.as_dict()
        keep = ("asset", "cve", "name", "tier", "due", "owner", "exposure", "criticality", "in_kev", "ransomware",
                "epss", "cvss", "reasons")
        out = {k: d.get(k) for k in keep}
        out["confirmed"] = f.origin == "scanner"
        out["match"] = f.match_label
        return out

    # --- tools ---------------------------------------------------------------------------------
    def vulnrank_summary(self):
        ranked = self.ranked()
        return {"findings": len(ranked), "by_tier": {t: sum(1 for f in ranked if f.tier == t) for t in TIERS},
                "data_gaps": sorted(set(self.sources.problems))}

    def vulnrank_top(self, limit=10, tier=None):
        ranked = [f for f in self.ranked() if tier is None or f.tier == tier]
        return {"findings": [self._brief(f) for f in ranked[:max(1, min(int(limit), 50))]], "total": len(ranked)}

    def vulnrank_asset(self, asset):
        name = str(asset).strip().lower()
        hits = [f for f in self.ranked() if f.asset.lower() == name]
        known = any(a["name"].lower() == name for a in load_inventory(self.inventory_path))
        return {"asset": asset, "in_inventory": known, "findings": [self._brief(f) for f in hits]}

    def vulnrank_cve(self, cve):
        wanted = str(cve).strip().upper()
        return {"cve": wanted, "findings": [self._brief(f) for f in self.ranked() if f.cve.upper() == wanted]}

    # --- protocol ------------------------------------------------------------------------------
    def handle(self, message: dict):
        """Return the response for one JSON-RPC message, or None for a notification."""
        method, msg_id = message.get("method"), message.get("id")
        if msg_id is None:
            return None                                        # notifications get no reply
        try:
            if method == "initialize":
                asked = (message.get("params") or {}).get("protocolVersion")
                version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[-1]
                result = {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "vulnrank", "version": __version__},
                          "instructions": "Read-only vulnerability prioritization. Rankings are advice for a human "
                                          "patch owner. This server takes no actions."}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = self._call(message.get("params") or {})
            else:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        except Exception as exc:                               # a broken request must not kill the server
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32603, "message": f"{type(exc).__name__}: {exc}"}}
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _call(self, params: dict) -> dict:
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in {t["name"] for t in TOOLS}:
            return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
        try:
            data = getattr(self, name)(**args)
        except Exception as exc:
            return {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True}
        data["source"] = SOURCE
        return {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data, "isError": False}

    def serve(self, stdin=None, stdout=None):
        stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            else:
                response = self.handle(message) if isinstance(message, dict) else None
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vulnrank-mcp", description="vulnrank as a read-only MCP server (stdio).")
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--findings")
    parser.add_argument("--since-days", type=int, default=30)
    parser.add_argument("--cache", default=".vulnrank_cache")
    args = parser.parse_args(argv)
    if not Path(args.inventory).exists():
        sys.exit(f"inventory not found: {args.inventory}")
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8")
    VulnrankServer(args.inventory, args.findings, args.cache, args.since_days).serve()


if __name__ == "__main__":
    main()
