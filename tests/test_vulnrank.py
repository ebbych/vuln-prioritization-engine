import json
from datetime import date

import pytest

from vulnrank.brief import render
from vulnrank.engine import Finding, decide, kev_matches, load_findings, prioritize, product_matches
from vulnrank.sources import Sources, cve_url, parse_cve_record

TODAY = date(2026, 11, 13)
KEV = {"catalogVersion": "test", "vulnerabilities": [
    {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS",
     "vulnerabilityName": "PAN-OS Command Injection", "dateAdded": "2026-11-01", "dueDate": "2026-11-15",
     "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-0001", "vendorProject": "Google", "product": "Chromium V8",
     "vulnerabilityName": "V8 Type Confusion", "dateAdded": "2026-11-10", "dueDate": "2026-11-24",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2019-0001", "vendorProject": "Microsoft", "product": "Windows",
     "vulnerabilityName": "Old Windows bug", "dateAdded": "2019-05-01", "dueDate": "2019-06-01",
     "knownRansomwareCampaignUse": "Unknown"},
]}
RECORD = {"containers": {
    "cna": {"descriptions": [{"lang": "en", "value": "Command injection in GlobalProtect."}],
            "metrics": [{"cvssV3_1": {"baseScore": 10.0}}]},
    "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [
        {"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}}]}]}}
INVENTORY = [
    {"name": "fw", "vendor": "Palo Alto Networks", "product": "PAN-OS", "exposure": "internet", "criticality": "critical", "owner": "net"},
    {"name": "browsers", "vendor": "Google", "product": "Chromium", "exposure": "internet", "criticality": "medium"},
    {"name": "dc", "vendor": "Microsoft", "product": "Windows", "exposure": "internal", "criticality": "critical"},
    {"name": "wiki", "vendor": "Atlassian", "product": "Confluence", "exposure": "internal", "criticality": "low"},
]


def fake_fetch(epss_ok=True):
    def fetch(url):
        if "known_exploited" in url:
            return json.dumps(KEV).encode()
        if "api.first.org" in url:
            if not epss_ok:
                raise OSError("network down")
            return json.dumps({"data": [{"cve": "CVE-2024-3400", "epss": "0.943", "percentile": "0.999"},
                                        {"cve": "CVE-2023-9999", "epss": "0.62", "percentile": "0.98"}]}).encode()
        if "CVE-2024-3400" in url:
            return json.dumps(RECORD).encode()
        return json.dumps({"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 9.8}}]}}}).encode()
    return fetch


def run(tmp_path, findings=None, epss_ok=True):
    sources = Sources(tmp_path / "cache", fetch=fake_fetch(epss_ok))
    return prioritize(INVENTORY, sources, findings, since_days=30, today=TODAY), sources


def test_cve_url_buckets():
    assert cve_url("CVE-2024-3400").endswith("/cves/2024/3xxx/CVE-2024-3400.json")
    assert cve_url("cve-2026-125350").endswith("/cves/2026/125xxx/CVE-2026-125350.json")
    assert cve_url("CVE-2020-0796").endswith("/cves/2020/0xxx/CVE-2020-0796.json")


def test_parse_cve_record():
    parsed = parse_cve_record(RECORD)
    assert parsed["cvss"] == 10.0 and parsed["cvss_version"] == "3.1"
    assert (parsed["exploitation"], parsed["automatable"], parsed["technical_impact"]) == ("active", "yes", "total")
    assert parse_cve_record({})["cvss"] is None


def test_product_matching_is_whole_word():
    chromium = KEV["vulnerabilities"][1]
    assert product_matches(INVENTORY[1], chromium)
    assert not product_matches({"vendor": "Google", "product": "Chrom"}, chromium)
    assert not product_matches({"vendor": "Apple", "product": "Chromium"}, chromium)


def test_kev_window_excludes_old_entries():
    kev = {v["cveID"]: v for v in KEV["vulnerabilities"]}
    assert {cve for _, cve in kev_matches(INVENTORY, kev, 30, TODAY)} == {"CVE-2024-3400", "CVE-2026-0001"}


@pytest.mark.parametrize("kwargs,expected", [
    (dict(in_kev=True, exposure="internet", criticality="low"), "Act"),
    (dict(in_kev=True, exposure="internal", criticality="critical"), "Act"),
    (dict(in_kev=True, exposure="internal", criticality="low", ransomware=True), "Act"),
    (dict(in_kev=True, exposure="internal", criticality="medium"), "Attend"),
    (dict(epss=0.7, exposure="internet"), "Attend"),
    (dict(epss=0.7, exposure="internal"), "Track*"),
    (dict(exploitation="poc", automatable="yes", exposure="internet", criticality="high"), "Attend"),
    (dict(exploitation="poc"), "Track*"),
    (dict(cvss=9.8, exposure="internet"), "Track*"),
    (dict(cvss=9.8, exposure="internal"), "Track"),
    (dict(), "Track"),
])
def test_decision_rules(kwargs, expected):
    tier, reasons = decide(Finding(asset="a", cve="CVE-0-0", origin="scanner", **kwargs))
    assert tier == expected and reasons


def test_end_to_end_ranking(tmp_path):
    findings, sources = run(tmp_path, findings=[("wiki", "CVE-2023-9999"), ("ghost", "CVE-2023-1")])
    assert [(f.asset, f.cve, f.tier) for f in findings] == [
        ("fw", "CVE-2024-3400", "Act"), ("browsers", "CVE-2026-0001", "Act"), ("wiki", "CVE-2023-9999", "Track*")]
    fw = findings[0]
    assert fw.ransomware and fw.epss == 0.943 and fw.due == "2026-11-15" and fw.origin == "kev-match"
    assert findings[2].origin == "scanner"
    assert not sources.problems


def test_scanner_finding_wins_over_product_match(tmp_path):
    findings, _ = run(tmp_path, findings=[("fw", "CVE-2024-3400")])
    assert [f.origin for f in findings if f.asset == "fw"] == ["scanner"]


def test_match_states(tmp_path):
    findings, _ = run(tmp_path, findings=[("fw", "CVE-2024-3400"), ("wiki", "CVE-2023-9999", "not-met"),
                                          ("dc", "CVE-2023-9999", "met")])
    match = {(f.asset, f.cve): f.match for f in findings}
    assert match == {("fw", "CVE-2024-3400"): "version", ("browsers", "CVE-2026-0001"): "product",
                     ("wiki", "CVE-2023-9999"): "conditions-not-met", ("dc", "CVE-2023-9999"): "conditions-met"}
    fw = next(f for f in findings if f.asset == "fw")
    assert fw.match_label == "Version confirmed (scanner); exploit conditions not checked"
    assert fw.as_dict()["match_label"] == fw.match_label


def test_match_state_does_not_change_the_tier(tmp_path):
    unchecked, _ = run(tmp_path / "a", findings=[("fw", "CVE-2024-3400")])
    not_met, _ = run(tmp_path / "b", findings=[("fw", "CVE-2024-3400", "not-met")])
    assert [f.tier for f in unchecked] == [f.tier for f in not_met]


def test_load_findings_reads_optional_conditions(tmp_path):
    old = tmp_path / "old.csv"
    old.write_text("asset,cve\nfw,cve-2024-3400\n", encoding="utf-8")
    assert load_findings(old) == [("fw", "CVE-2024-3400", "")]
    new = tmp_path / "new.csv"
    new.write_text("asset,cve,conditions\nfw,CVE-1,met\nwiki,CVE-2,Not Met\ndc,CVE-3,\n", encoding="utf-8")
    assert [c for _, _, c in load_findings(new)] == ["met", "not-met", ""]
    bad = tmp_path / "bad.csv"
    bad.write_text("asset,cve,conditions\nfw,CVE-1,maybe\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        load_findings(bad)


def test_brief_shows_match_state(tmp_path):
    findings, sources = run(tmp_path, findings=[("fw", "CVE-2024-3400")])
    text = render(findings, sources.problems, today=TODAY)
    assert "| Match |" in text
    assert "exploit conditions not checked" in text and "Product match only; check version" in text


def test_missing_epss_degrades_and_is_reported(tmp_path):
    findings, sources = run(tmp_path, epss_ok=False)
    assert findings[0].tier == "Act" and findings[0].epss is None
    assert any("EPSS unavailable" in p for p in sources.problems)
    assert "Data gaps in this run" in render(findings, sources.problems, today=TODAY)


def test_brief_reports_changes(tmp_path):
    findings, sources = run(tmp_path)
    previous = {"fw|CVE-2024-3400": "Attend", "old|CVE-2020-1": "Track"}
    text = render(findings, sources.problems, previous, "test", TODAY)
    assert "CVE-2024-3400 on fw (was Attend)" in text
    assert "CVE-2026-0001 on browsers (NEW)" in text
    assert "No longer listed: CVE-2020-1 on old" in text
    assert "## Act: fix or mitigate now" in text


def test_dashboard_embeds_findings_safely(tmp_path):
    from vulnrank.dashboard import render_html
    findings, sources = run(tmp_path)
    findings[0].name = 'Evil </script><script>alert(1)</script> name'
    previous = {findings[0].key: "Track", "gone-host|CVE-2000-0001": "Act"}
    html = render_html(findings, ["EPSS unavailable"], previous, "2026.11.13", today=date(2026, 11, 14))
    assert html.count("</script>") == 2                      # only the page's own two script blocks close
    blob = html.split('<script id="data" type="application/json">')[1].split("</script>")[0]
    data = json.loads(blob)
    assert len(data["findings"]) == len(findings) and data["today"] == "2026-11-14"
    assert data["findings"][0]["change"] == "was Track" and data["findings"][0]["name"].startswith("Evil </script>")
    assert data["resolved"] == [{"asset": "gone-host", "cve": "CVE-2000-0001"}]
    assert data["problems"] == ["EPSS unavailable"] and [t["name"] for t in data["tiers"]] == ["Act", "Attend", "Track*", "Track"]


def _server(tmp_path):
    from vulnrank.mcp_server import VulnrankServer
    return VulnrankServer("examples/inventory.yaml", "examples/findings.csv",
                          sources=Sources(tmp_path / "cache", fetch=fake_fetch(True)))


def _rpc(server, method, params=None, msg_id=1):
    return server.handle({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}})


def test_mcp_server_handshake_and_tool_list(tmp_path):
    server = _server(tmp_path)
    init = _rpc(server, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})["result"]
    assert init["protocolVersion"] == "2025-06-18" and init["serverInfo"]["name"] == "vulnrank"
    assert _rpc(server, "initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == "2025-11-25"
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    names = [t["name"] for t in _rpc(server, "tools/list")["result"]["tools"]]
    assert names == ["vulnrank_summary", "vulnrank_top", "vulnrank_asset", "vulnrank_cve"]
    assert _rpc(server, "resources/list")["error"]["code"] == -32601


def test_mcp_server_tools_are_read_only_answers_with_a_source_label(tmp_path):
    server = _server(tmp_path)
    top = _rpc(server, "tools/call", {"name": "vulnrank_top", "arguments": {"limit": 3}})["result"]
    data = top["structuredContent"]
    assert top["isError"] is False and json.loads(top["content"][0]["text"]) == data
    assert 1 <= len(data["findings"]) <= 3 and data["source"]["tool"] == "vulnrank"
    assert all("confirmed" in f and f["match"] and f["reasons"] for f in data["findings"])
    first = data["findings"][0]
    asset = _rpc(server, "tools/call", {"name": "vulnrank_asset", "arguments": {"asset": first["asset"].upper()}})
    assert asset["result"]["structuredContent"]["in_inventory"] is True
    assert first["cve"] in [f["cve"] for f in asset["result"]["structuredContent"]["findings"]]
    nothing = _rpc(server, "tools/call", {"name": "vulnrank_asset", "arguments": {"asset": "no-such-host"}})
    assert nothing["result"]["structuredContent"]["in_inventory"] is False
    assert nothing["result"]["structuredContent"]["findings"] == []
    assert _rpc(server, "tools/call", {"name": "delete_everything", "arguments": {}})["result"]["isError"] is True
    assert _rpc(server, "tools/call", {"name": "vulnrank_asset", "arguments": {}})["result"]["isError"] is True


def test_mcp_server_stdio_loop_survives_bad_input(tmp_path):
    import io
    server = _server(tmp_path)
    out = io.StringIO()
    server.serve(io.StringIO('not json\n\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n[1,2]\n'), out)
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert replies[0]["error"]["code"] == -32700 and replies[1] == {"jsonrpc": "2.0", "id": 7, "result": {}}
