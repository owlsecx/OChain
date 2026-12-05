from .core import *  # noqa: F401,F403
from . import core as _core
globals().update({k: v for k, v in vars(_core).items() if not k.startswith("__")})

#   FILE I/O HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def atomic_write_json(path: str, data: Any):
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        os.replace(tmp, path)
    except Exception:
        try: os.unlink(tmp)
        except: pass
        raise

def append_jsonl(path: str, obj: Any):
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")

def write_csv(path: str, rows: List[Dict[str, Any]]):
    if not rows:
        return
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

def write_html_report(path: str, report: Dict[str, Any]):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    risk    = report.get("risk", {})
    score   = risk.get("risk_score", 0)
    level   = risk.get("risk_level", "None")
    sev_map = risk.get("severity_breakdown", {})

    color_map = {
        "Critical": "#ff4444", "High": "#ff8800",
        "Medium": "#ffcc00",   "Low": "#44ff88", "None": "#888888"
    }
    badge_color = color_map.get(level, "#888888")

    events_html = ""
    for e in report.get("events", []):
        sc   = sev_color_html(e.get("severity", "Low"))
        tech = e.get("mitre", {}).get("technique", "?")
        events_html += f"""
        <tr>
          <td class="mono dimtext">{e.get('ts_utc','')[:19]}</td>
          <td><span class="badge" style="background:{sc}">{e.get('severity','')}</span></td>
          <td class="mono">{tech}</td>
          <td>{e.get('module','')}</td>
          <td>{e.get('action','')}</td>
        </tr>"""

    mitre_html = "".join(
        f'<span class="mitre-tag">{t}</span>'
        for t in report.get("mitre_coverage", [])
    )

    sev_rows = "".join(
        '<tr><td>{}</td><td style="color:{}">{}</td></tr>'.format(s, color_map.get(s, "#fff"), c)
        for s, c in sev_map.items()
    )

    host_info = report.get("host", {})

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>OChain Report — {report.get('generated_utc','')[:10]}</title>
  <style>
    :root {{
      --bg:     #0d1117; --bg2: #161b22; --bg3: #21262d;
      --border: #30363d; --text: #e6edf3; --dim: #7d8590;
      --cyan:   #58a6ff; --green: #3fb950; --orange: #d29922;
      --red:    #f85149; --magenta: #bc8cff;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; padding: 2rem; }}
    h1, h2, h3 {{ color: var(--cyan); margin-bottom: .5rem; }}
    h1 {{ font-size: 1.8rem; border-bottom: 1px solid var(--border); padding-bottom: .5rem; }}
    h2 {{ font-size: 1.2rem; margin-top: 1.5rem; }}
    .card {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; padding: 1.2rem; margin-bottom: 1rem; }}
    .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }}
    .grid-3 {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1rem; }}
    .badge {{ display: inline-block; padding: .15rem .5rem; border-radius: 12px; font-size: .75rem; font-weight: 700; color: #000; }}
    .score-big {{ font-size: 3rem; font-weight: 700; }}
    .meta {{ color: var(--dim); font-size: .85rem; }}
    .mono {{ font-family: "SFMono-Regular", Consolas, monospace; font-size: .85rem; }}
    .dimtext {{ color: var(--dim); }}
    table {{ width: 100%; border-collapse: collapse; font-size: .9rem; }}
    th {{ text-align: left; padding: .5rem; border-bottom: 1px solid var(--border); color: var(--cyan); }}
    td {{ padding: .45rem .5rem; border-bottom: 1px solid var(--border); word-break: break-word; }}
    tr:hover td {{ background: var(--bg3); }}
    .mitre-tag {{ display: inline-block; margin: .15rem; padding: .2rem .5rem; border-radius: 4px; font-size: .75rem; background: var(--bg3); border: 1px solid var(--border); color: var(--magenta); font-family: monospace; }}
    .bar-wrap {{ background: var(--bg3); border-radius: 4px; height: 14px; overflow: hidden; }}
    .bar-fill {{ height: 100%; background: {badge_color}; border-radius: 4px; width: {score}%; }}
    .risk-badge {{ display: inline-block; padding: .3rem .8rem; border-radius: 6px; font-weight: 700; background: {badge_color}; color: #000; font-size: 1.1rem; }}
    footer {{ margin-top: 2rem; text-align: center; color: var(--dim); font-size: .8rem; }}
    @media(max-width:700px) {{ .grid-2,.grid-3 {{ grid-template-columns:1fr; }} }}
  </style>
</head>
<body>
  <h1>🦉 OChain — Simulation Report</h1>
  <p class="meta">Generated: {report.get('generated_utc','')} | Version: {report.get('version','')} | Session: {report.get('session_id','')}</p>

  <div class="grid-3" style="margin-top:1rem">
    <div class="card">
      <h2>Risk Score</h2>
      <div class="score-big" style="color:{badge_color}">{score}</div>
      <div class="bar-wrap" style="margin:.5rem 0"><div class="bar-fill"></div></div>
      <span class="risk-badge">{level}</span>
    </div>
    <div class="card">
      <h2>Session</h2>
      <table><tbody>
        <tr><td class="dimtext">Profile</td><td>{report.get('profile','')}</td></tr>
        <tr><td class="dimtext">Total Events</td><td>{risk.get('total_events',0)}</td></tr>
        <tr><td class="dimtext">High/Critical</td><td style="color:var(--red)">{risk.get('high_critical_count',0)}</td></tr>
        <tr><td class="dimtext">Operator</td><td>{report.get('operator','—')}</td></tr>
      </tbody></table>
    </div>
    <div class="card">
      <h2>Host</h2>
      <table><tbody>
        <tr><td class="dimtext">Hostname</td><td class="mono">{host_info.get('hostname','')}</td></tr>
        <tr><td class="dimtext">OS</td><td class="mono">{host_info.get('platform','')[:40]}</td></tr>
        <tr><td class="dimtext">IP</td><td class="mono">{host_info.get('local_ip','')}</td></tr>
        <tr><td class="dimtext">User</td><td class="mono">{host_info.get('user','')}</td></tr>
      </tbody></table>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h2>Severity Breakdown</h2>
      <table><tbody>{sev_rows}</tbody></table>
    </div>
    <div class="card">
      <h2>MITRE ATT&CK Coverage</h2>
      <div>{mitre_html}</div>
    </div>
  </div>

  <div class="card">
    <h2>Event Log ({report.get('total_events',0)} events)</h2>
    <table>
      <thead><tr><th>Timestamp</th><th>Severity</th><th>MITRE</th><th>Module</th><th>Action</th></tr></thead>
      <tbody>{events_html}</tbody>
    </table>
  </div>

  <footer>OChain {report.get('version','')} · {WEBSITE} · {DEVELOPER} · Authorized defensive use only</footer>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

def sev_color_html(sev: str) -> str:
    m = {"Critical": "#f85149", "High": "#d29922",
         "Medium": "#e3b341", "Low": "#3fb950", "Info": "#58a6ff"}
    return m.get(sev, "#7d8590")

def write_xml_report(path: str, report: Dict[str, Any]):
    root = ET.Element("OChainReport", version=report.get("version",""),
                      generated=report.get("generated_utc",""))
    _dict_to_xml(root, report)
    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    with open(path, "wb") as f:
        tree.write(f, xml_declaration=True, encoding="utf-8")

def _dict_to_xml(parent: ET.Element, data: Any, tag: str = "item"):
    if isinstance(data, dict):
        for k, v in data.items():
            child = ET.SubElement(parent, _safe_xml_tag(k))
            _dict_to_xml(child, v)
    elif isinstance(data, list):
        for item in data:
            child = ET.SubElement(parent, tag)
            _dict_to_xml(child, item)
    else:
        parent.text = str(data)

def _safe_xml_tag(s: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_\-]", "_", str(s))
    return s if s and s[0].isalpha() else "x_" + s

# ══════════════════════════════════════════════════════════════════════════════
