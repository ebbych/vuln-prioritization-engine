"""The dashboard: the same ranked findings as the brief, as one self-contained HTML page.

The page needs no server and no internet. Open the file in a browser, or attach it to an email.
All data is embedded as JSON and written into the page with textContent, never as HTML, because
vulnerability names and asset names come from outside sources.
"""
import json
from datetime import date

from .brief import MEANING, _change
from .engine import TIERS, Finding

SLA_NOTE = {"Act": "2 days", "Attend": "7 days", "Track*": "30 days", "Track": "90 days"}


def _payload(findings, problems, previous, kev_version, today) -> dict:
    rows = []
    for f in findings:
        row = f.as_dict()
        row["change"] = _change(f, previous)
        row["confirmed"] = f.origin == "scanner"
        rows.append(row)
    resolved = []
    if previous is not None:
        for key in sorted(set(previous) - {f.key for f in findings}):
            asset, cve = key.split("|")
            resolved.append({"asset": asset, "cve": cve})
    return {"today": today.isoformat(), "kev_version": kev_version, "problems": sorted(set(problems)),
            "tiers": [{"name": t, "meaning": MEANING[t], "sla": SLA_NOTE[t]} for t in TIERS],
            "has_previous": previous is not None, "resolved": resolved, "findings": rows}


def render_html(findings: list[Finding], problems: list[str], previous: dict | None = None,
                kev_version: str | None = None, today: date | None = None) -> str:
    data = _payload(findings, problems, previous, kev_version, today or date.today())
    # "</" must not appear inside a <script> block, and U+2028/2029 break JavaScript string parsing.
    blob = json.dumps(data).replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return TEMPLATE.replace("__DATA__", blob)


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnerability dashboard</title>
<style>
:root {
  --bg: #f6f7f9; --panel: #ffffff; --ink: #16191f; --muted: #5b6472; --line: #dfe3ea; --hover: #f0f3f8;
  --act: #b3261e; --act-bg: #fdecea; --attend: #9a5b00; --attend-bg: #fff3dc;
  --trackw: #1f5fa8; --trackw-bg: #e6f0fb; --track: #4a5361; --track-bg: #eceff3; --accent: #1f5fa8;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #111418; --panel: #1a1e25; --ink: #e8ebf0; --muted: #9aa4b2; --line: #2c333d; --hover: #222831;
    --act: #ff8a80; --act-bg: #3a1a18; --attend: #ffc266; --attend-bg: #3a2a0c;
    --trackw: #8ebcf5; --trackw-bg: #162a42; --track: #b3bcc9; --track-bg: #262c35; --accent: #8ebcf5;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 1180px; margin: 0 auto; padding: 28px 20px 48px; }
header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 16px; margin-bottom: 18px; }
h1 { font-size: 22px; margin: 0; letter-spacing: -0.01em; }
.sub { color: var(--muted); font-size: 13px; }
.tiles { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }
.tile { background: var(--panel); border: 1px solid var(--line); border-left: 5px solid var(--c);
  border-radius: 8px; padding: 12px 14px; text-align: left; cursor: pointer; color: inherit; font: inherit; }
.tile:hover { background: var(--hover); }
.tile[aria-pressed="true"] { outline: 2px solid var(--c); outline-offset: 1px; }
.tile .n { font-size: 30px; font-weight: 650; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tile .t { font-weight: 650; color: var(--c); }
.tile .m { color: var(--muted); font-size: 13px; }
.notice { background: var(--attend-bg); border: 1px solid var(--attend); border-radius: 8px;
  padding: 10px 14px; margin-bottom: 16px; font-size: 14px; }
.notice ul { margin: 6px 0 0; padding-left: 20px; }
.panel { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; margin-bottom: 16px; }
.panel h2 { font-size: 15px; margin: 0; padding: 12px 14px; border-bottom: 1px solid var(--line); }
.changes { list-style: none; margin: 0; padding: 8px 14px 12px; display: grid; gap: 6px; font-size: 14px; }
.controls { display: flex; flex-wrap: wrap; gap: 10px; padding: 12px 14px; border-bottom: 1px solid var(--line);
  align-items: center; }
.controls input, .controls select { font: inherit; color: inherit; background: var(--bg);
  border: 1px solid var(--line); border-radius: 6px; padding: 6px 9px; }
.controls input[type=search] { flex: 1 1 220px; min-width: 160px; }
.controls label { font-size: 13px; color: var(--muted); display: flex; align-items: center; gap: 6px; }
.count { margin-left: auto; color: var(--muted); font-size: 13px; }
.wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); white-space: nowrap;
  cursor: pointer; user-select: none; }
th[aria-sort="ascending"]::after { content: " \25B2"; } th[aria-sort="descending"]::after { content: " \25BC"; }
tbody tr.row { cursor: pointer; } tbody tr.row:hover { background: var(--hover); }
td.num { font-variant-numeric: tabular-nums; white-space: nowrap; }
.pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 650;
  background: var(--b); color: var(--c); white-space: nowrap; }
.tag { display: inline-block; padding: 1px 7px; border-radius: 4px; font-size: 12px; border: 1px solid var(--line);
  color: var(--muted); margin-left: 6px; white-space: nowrap; }
.tag.new { border-color: var(--accent); color: var(--accent); }
.late { color: var(--act); font-weight: 650; }
.cve { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 13px; white-space: nowrap; }
.name { color: var(--muted); font-size: 13px; }
tr.detail td { background: var(--bg); padding: 12px 16px 16px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px 22px; }
.grid dt { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.grid dd { margin: 0; }
.why { margin: 0 0 12px; padding-left: 20px; }
.empty { padding: 28px; text-align: center; color: var(--muted); }
footer { color: var(--muted); font-size: 13px; }
a { color: var(--accent); }
@media (max-width: 720px) { .tiles { grid-template-columns: repeat(2, 1fr); } .hide-s { display: none; } }
</style>
</head>
<body>
<main>
  <header>
    <h1>Vulnerability dashboard</h1>
    <span class="sub" id="sub"></span>
  </header>
  <div class="tiles" id="tiles"></div>
  <div id="notice"></div>
  <div id="changes"></div>
  <section class="panel">
    <div class="controls">
      <input type="search" id="q" placeholder="Search asset, CVE, product, vulnerability" aria-label="Search">
      <label>Owner <select id="owner"><option value="">All</option></select></label>
      <label>Exposure <select id="exposure"><option value="">All</option></select></label>
      <label><input type="checkbox" id="confirmed"> Confirmed by scanner only</label>
      <span class="count" id="count"></span>
    </div>
    <div class="wrap">
      <table>
        <thead><tr>
          <th data-k="tier">Tier</th><th data-k="asset">Asset</th><th data-k="cve">Vulnerability</th>
          <th data-k="due">Fix by</th><th data-k="owner" class="hide-s">Owner</th>
          <th data-k="epss" class="hide-s">EPSS</th><th data-k="cvss" class="hide-s">CVSS</th>
        </tr></thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div class="empty" id="empty" hidden>Nothing matches these filters.</div>
  </section>
  <footer>
    Click a row for the reasons behind its tier. Rules: <b>Act</b> = exploited in the wild and the asset is
    internet-facing, high-criticality, or the flaw is used by ransomware. <b>Attend</b> = exploited elsewhere, or very
    likely to be (EPSS at least 50%) on an internet-facing asset. <b>Track*</b> = elevated likelihood, a public
    proof-of-concept, or CVSS 9+ on an internet-facing asset. <b>Track</b> = everything else.
    Product-name matches are not version checks.
  </footer>
</main>
<script id="data" type="application/json">__DATA__</script>
<script>
(function () {
  var D = JSON.parse(document.getElementById("data").textContent);
  var COLOR = { "Act": "act", "Attend": "attend", "Track*": "trackw", "Track": "track" };
  var RANK = {}; D.tiers.forEach(function (t, i) { RANK[t.name] = i; });
  var state = { tier: "", q: "", owner: "", exposure: "", confirmed: false, sort: "tier", dir: 1, open: {} };

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function tierVars(e, tier) {
    e.style.setProperty("--c", "var(--" + COLOR[tier] + ")");
    e.style.setProperty("--b", "var(--" + COLOR[tier] + "-bg)");
  }
  function pct(x) { return x === null || x === undefined ? "-" : (x * 100).toFixed(x < 0.1 || (x >= 0.995 && x < 1) ? 1 : 0) + "%"; }
  function daysLeft(due) {
    if (!due) return null;
    return Math.round((Date.parse(due) - Date.parse(D.today)) / 86400000);
  }

  document.getElementById("sub").textContent = D.today + " \u00b7 " + D.findings.length + " findings" +
    (D.kev_version ? " \u00b7 CISA KEV catalog " + D.kev_version : "");

  // Tier tiles: counts, and click to filter.
  var tiles = document.getElementById("tiles");
  D.tiers.forEach(function (t) {
    var b = el("button", "tile"); b.type = "button"; tierVars(b, t.name);
    b.setAttribute("aria-pressed", "false");
    var n = D.findings.filter(function (f) { return f.tier === t.name; }).length;
    b.appendChild(el("div", "n", n));
    b.appendChild(el("div", "t", t.name));
    b.appendChild(el("div", "m", t.meaning + " \u00b7 " + t.sla));
    b.addEventListener("click", function () {
      state.tier = state.tier === t.name ? "" : t.name;
      Array.prototype.forEach.call(tiles.children, function (c) { c.setAttribute("aria-pressed", "false"); });
      if (state.tier) b.setAttribute("aria-pressed", "true");
      draw();
    });
    tiles.appendChild(b);
  });

  if (D.problems.length) {
    var box = el("div", "notice");
    box.appendChild(el("b", null, "Data gaps in this run. "));
    box.appendChild(document.createTextNode("The tiers below were decided without the missing data:"));
    var ul = el("ul"); D.problems.forEach(function (p) { ul.appendChild(el("li", null, p)); });
    box.appendChild(ul); document.getElementById("notice").appendChild(box);
  }

  if (D.has_previous) {
    var changed = D.findings.filter(function (f) { return f.change; });
    var panel = el("section", "panel"); panel.appendChild(el("h2", null, "Changed since the last run"));
    var list = el("ul", "changes");
    if (!changed.length && !D.resolved.length) list.appendChild(el("li", "sub", "Nothing changed."));
    changed.forEach(function (f) {
      var li = el("li"); var p = el("span", "pill", f.tier); tierVars(p, f.tier); li.appendChild(p);
      li.appendChild(document.createTextNode(" " + f.cve + " on " + f.asset + " "));
      li.appendChild(el("span", "tag" + (f.change === "NEW" ? " new" : ""), f.change === "NEW" ? "new" : f.change));
      list.appendChild(li);
    });
    D.resolved.forEach(function (r) { list.appendChild(el("li", "sub", "No longer listed: " + r.cve + " on " + r.asset)); });
    panel.appendChild(list); document.getElementById("changes").appendChild(panel);
  }

  function fill(id, key) {
    var sel = document.getElementById(id), seen = {};
    D.findings.forEach(function (f) { if (f[key]) seen[f[key]] = 1; });
    Object.keys(seen).sort().forEach(function (v) { var o = el("option", null, v); o.value = v; sel.appendChild(o); });
    sel.addEventListener("change", function () { state[id] = sel.value; draw(); });
  }
  fill("owner", "owner"); fill("exposure", "exposure");
  document.getElementById("q").addEventListener("input", function (e) { state.q = e.target.value.toLowerCase(); draw(); });
  document.getElementById("confirmed").addEventListener("change", function (e) { state.confirmed = e.target.checked; draw(); });
  Array.prototype.forEach.call(document.querySelectorAll("th[data-k]"), function (th) {
    th.addEventListener("click", function () {
      var k = th.getAttribute("data-k");
      state.dir = state.sort === k ? -state.dir : 1; state.sort = k; draw();
    });
  });

  function value(f, k) {
    if (k === "tier") return RANK[f.tier];
    if (k === "epss" || k === "cvss") return f[k] === null || f[k] === undefined ? -1 : f[k];
    return (f[k] || "").toString().toLowerCase();
  }
  function detail(f) {
    var tr = el("tr", "detail"); var td = el("td"); td.colSpan = 7;
    td.appendChild(el("div", "grid-title sub", "Why this tier"));
    var why = el("ul", "why"); (f.reasons || []).forEach(function (r) { why.appendChild(el("li", null, r)); });
    td.appendChild(why);
    var dl = el("dl", "grid");
    [["Product", f.product], ["Exposure", f.exposure], ["Criticality", f.criticality],
     ["Known exploited (KEV)", f.in_kev ? "Yes, added " + (f.kev_added || "?") : "No"],
     ["CISA's own deadline", f.kev_due], ["Used by ransomware", f.ransomware ? "Yes" : "No"],
     ["EPSS", f.epss === null || f.epss === undefined ? null : pct(f.epss) + " chance of exploitation in 30 days"],
     ["Exploitation (SSVC)", f.exploitation], ["Automatable (SSVC)", f.automatable],
     ["Technical impact (SSVC)", f.technical_impact],
     ["Confirmed on this asset", f.confirmed ? "Yes, scanner finding" : "No. Product match only; check the version"]
    ].forEach(function (pair) {
      if (pair[1] === null || pair[1] === undefined || pair[1] === "") return;
      var d = el("div"); d.appendChild(el("dt", null, pair[0])); d.appendChild(el("dd", null, pair[1])); dl.appendChild(d);
    });
    td.appendChild(dl);
    if (/^CVE-\d{4}-\d+$/.test(f.cve)) {
      var p = el("p", "sub"); var a = el("a", null, "Open the CVE record");
      a.href = "https://www.cve.org/CVERecord?id=" + encodeURIComponent(f.cve); a.target = "_blank"; a.rel = "noopener";
      p.appendChild(a); td.appendChild(p);
    }
    tr.appendChild(td); return tr;
  }

  function draw() {
    var rows = D.findings.filter(function (f) {
      if (state.tier && f.tier !== state.tier) return false;
      if (state.owner && f.owner !== state.owner) return false;
      if (state.exposure && f.exposure !== state.exposure) return false;
      if (state.confirmed && !f.confirmed) return false;
      if (state.q) {
        var hay = [f.asset, f.cve, f.product, f.name, f.owner].join(" ").toLowerCase();
        if (hay.indexOf(state.q) < 0) return false;
      }
      return true;
    });
    rows.sort(function (a, b) {
      var x = value(a, state.sort), y = value(b, state.sort);
      return (x < y ? -1 : x > y ? 1 : 0) * state.dir || RANK[a.tier] - RANK[b.tier];
    });
    Array.prototype.forEach.call(document.querySelectorAll("th[data-k]"), function (th) {
      if (th.getAttribute("data-k") === state.sort) th.setAttribute("aria-sort", state.dir > 0 ? "ascending" : "descending");
      else th.removeAttribute("aria-sort");
    });
    var body = document.getElementById("rows"); body.textContent = "";
    rows.forEach(function (f) {
      var key = f.asset + "|" + f.cve;
      var tr = el("tr", "row"); tr.tabIndex = 0;
      var t = el("td"); var pill = el("span", "pill", f.tier); tierVars(pill, f.tier); t.appendChild(pill); tr.appendChild(t);
      var a = el("td", null, f.asset);
      if (f.change) a.appendChild(el("span", "tag" + (f.change === "NEW" ? " new" : ""), f.change === "NEW" ? "new" : f.change));
      tr.appendChild(a);
      var v = el("td"); v.appendChild(el("div", "cve", f.cve));
      if (f.name) v.appendChild(el("div", "name", f.name));
      if (!f.confirmed) v.appendChild(el("div", "name", "Product match only; check version"));
      tr.appendChild(v);
      var left = daysLeft(f.due);
      var d = el("td", "num", f.due || "-");
      if (left !== null) d.appendChild(el("div", left < 0 ? "late" : "name",
        left < 0 ? -left + " days overdue" : left === 0 ? "today" : "in " + left + " days"));
      tr.appendChild(d);
      tr.appendChild(el("td", "hide-s", f.owner || "-"));
      tr.appendChild(el("td", "num hide-s", pct(f.epss)));
      tr.appendChild(el("td", "num hide-s", f.cvss === null || f.cvss === undefined ? "-" : f.cvss));
      function toggle() { state.open[key] = !state.open[key]; draw(); }
      tr.addEventListener("click", toggle);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
      body.appendChild(tr);
      if (state.open[key]) body.appendChild(detail(f));
    });
    document.getElementById("empty").hidden = rows.length > 0;
    document.getElementById("count").textContent = rows.length + " of " + D.findings.length + " shown";
  }
  draw();
})();
</script>
</body>
</html>
"""
