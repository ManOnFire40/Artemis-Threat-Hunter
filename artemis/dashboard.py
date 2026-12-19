"""A read-only dashboard for managers: coverage, gaps, hunting activity and the POC summary on one page.

snapshot() gathers the numbers; render() turns them into one self-contained HTML page (no script, no outside
request), in the app's dark palette. It can be saved as a file to send, or served on a link: Server is a tiny
read-only HTTP server that answers GET on one random path (a 128-bit token) and nothing else. It binds to this
computer only unless the analyst chooses the local network, and stops when asked or when Artemis closes."""
import html
import secrets
import socket
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _e(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _pct(a, b) -> int:
    return round(100 * a / b) if b else 0


CSS = """
:root{--bg:#0b1220;--panel:#111a2e;--raised:#16213a;--border:#22304d;--text:#e6ecf5;--muted:#8b95a7;--accent:#3b82f6;
--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{padding:28px 36px 18px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap}
h1{margin:0;font-size:24px}h1 span{color:var(--accent)}.sub{color:var(--muted);margin-top:4px}
main{padding:24px 36px 48px;max-width:1400px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:24px}
.tile{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.tile b{display:block;font-size:28px;line-height:1.1}.tile span{color:var(--muted);font-size:12px}
.tile.bad b{color:var(--bad)}.tile.warn b{color:var(--warn)}.tile.ok b{color:var(--ok)}
section{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin-bottom:18px}
h2{font-size:16px;margin:0 0 12px}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px}.bar{height:8px;background:var(--raised);border-radius:4px;overflow:hidden;min-width:120px}
.bar i{display:block;height:100%;background:var(--accent)}.muted{color:var(--muted)}.pill{display:inline-block;border:1px solid var(--border);border-radius:999px;padding:0 8px;font-size:12px;margin:0 4px 4px 0}
.pill.bad{border-color:var(--bad);color:#fca5a5}.pill.warn{border-color:var(--warn);color:#fcd34d}.pill.ok{border-color:var(--ok);color:#86efac}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}@media(max-width:900px){.grid2{grid-template-columns:1fr}header,main{padding-left:16px;padding-right:16px}}
footer{color:var(--muted);font-size:12px;padding:0 36px 32px}
"""


def render(s: dict) -> str:
    when = s.get("generated") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    t = s.get("totals") or {}
    out = ["<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
           "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
           "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           f"<title>{_e(s.get('title') or 'Threat hunting dashboard')}</title><style>{CSS}</style></head><body>",
           f"<header><div><h1>Artemis <span>Threat Hunter</span></h1><div class=\"sub\">{_e(s.get('title') or 'Threat hunting dashboard')}"
           f"{(' · ' + _e(s['org'])) if s.get('org') else ''}</div></div><div class=\"sub\">Read only · updated {_e(when)}</div></header><main>"]
    tiles = [(t.get("techniques_huntable", 0), "ATT&CK techniques huntable on " + _e(s.get("platform_label") or "the main platform"), ""),
             (f"{t.get('coverage_pct', 0)}%", "of the ATT&CK catalog covered", ""),
             (t.get("gaps", "–"), "detection gaps (huntable, no alert)", "warn" if t.get("gaps") else ""),
             (t.get("cases_open", 0), "open cases", ""),
             (t.get("scheduled", 0), "nightly scheduled hunts", ""),
             (t.get("new_hits", 0), "new hits from scheduled hunts (7 days)", "bad" if t.get("new_hits") else "ok"),
             (t.get("drift_alerts", 0), "data source alerts (stopped, dropped or a field gone)", "bad" if t.get("drift_alerts") else "ok")]
    out.append("<div class=\"tiles\">" + "".join(f"<div class=\"tile {c}\"><b>{_e(v)}</b><span>{lab}</span></div>" for v, lab, c in tiles) + "</div>")
    plats = s.get("platforms") or []
    if plats:
        out.append("<section><h2>Coverage by platform</h2><table><tr><th>Platform</th><th>Techniques huntable</th><th></th><th>Queries</th></tr>")
        for p in plats:
            out.append(f"<tr><td>{_e(p['label'])}</td><td>{p['techniques']}</td><td><div class=\"bar\"><i style=\"width:{_pct(p['techniques'], t.get('catalog') or 1)}%\"></i></div></td><td>{p['queries']}</td></tr>")
        out.append("</table></section>")
    out.append("<div class=\"grid2\">")
    tac = s.get("tactics") or []
    if tac:
        out.append("<section><h2>Coverage by tactic on " + _e(s.get("platform_label")) + "</h2><table><tr><th>Tactic</th><th>Huntable</th><th></th></tr>")
        for row in tac:
            out.append(f"<tr><td>{_e(row['tactic'])}</td><td>{row['huntable']} of {row['total']}</td><td><div class=\"bar\"><i style=\"width:{_pct(row['huntable'], row['total'])}%\"></i></div></td></tr>")
        out.append("</table></section>")
    gaps = s.get("gaps") or []
    out.append("<section><h2>Top detection gaps</h2>")
    if gaps:
        out.append("<table><tr><th>Technique</th><th>Hunt queries</th><th>Mitigate (MITRE D3FEND)</th></tr>")
        for g in gaps[:15]:
            out.append(f"<tr><td>{_e(g['id'])} {_e(g['name'])}</td><td>{g['hunts']}</td><td>{''.join('<span class=pill>' + _e(m) + '</span>' for m in g.get('d3fend') or [])}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class=\"muted\">Run a detection gap analysis on the Coverage tab to fill this in.</p>")
    out.append("</section></div>")
    act = s.get("activity") or {}
    out.append("<div class=\"grid2\"><section><h2>Hunting activity</h2><table>")
    for lab, key in (("Campaigns", "campaigns"), ("Cases", "cases"), ("Playbook runs", "playbook_runs"),
                     ("Malware reports", "malware_reports"), ("Hunts written by the team", "my_hunts"),
                     ("Techniques proven with attack simulation", "validated")):
        if key in act:
            out.append(f"<tr><td>{lab}</td><td>{_e(act[key])}</td></tr>")
    out.append("</table></section>")
    recent = s.get("recent_cases") or []
    out.append("<section><h2>Recent cases</h2>")
    if recent:
        out.append("<table><tr><th>Case</th><th>Status</th><th>Updated</th></tr>" + "".join(
            f"<tr><td>{_e(c['name'])}</td><td>{_e(c.get('status'))}</td><td>{_e(str(c.get('updated') or '')[:10])}</td></tr>" for c in recent[:8]) + "</table>")
    else:
        out.append("<p class=\"muted\">No case yet.</p>")
    out.append("</section></div>")
    drift = s.get("drift") or []
    if drift:
        out.append("<section><h2>Data source health</h2><table><tr><th>Environment</th><th>Checked</th><th>Status</th></tr>")
        for d in drift:
            st = "<span class=\"pill ok\">healthy</span>" if d["ok"] else "".join(
                f"<span class=\"pill {'bad' if f['level'] == 'stopped' else 'warn'}\">{_e(f['text'])}</span>" for f in d["findings"][:4] if f["level"] != "new")
            out.append(f"<tr><td>{_e(d['environment'])}</td><td>{_e(str(d['checked'])[:16].replace('T', ' '))}</td><td>{st}</td></tr>")
        out.append("</table></section>")
    poc = s.get("poc")
    if poc:
        out.append("<section><h2>Proof of concept</h2><table>" + "".join(
            f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>" for k, v in poc) + "</table></section>")
    hist = s.get("history") or []
    if hist:
        out.append("<section><h2>Coverage over time</h2><table><tr><th>Month</th><th>Techniques huntable</th><th></th></tr>")
        for h in hist:
            out.append(f"<tr><td>{_e(h['month'])}</td><td>{h['huntable']}</td><td><div class=\"bar\"><i style=\"width:{_pct(h['huntable'], t.get('catalog') or 1)}%\"></i></div></td></tr>")
        out.append("</table></section>")
    out.append("</main><footer>Generated by Artemis Threat Hunter. This page is a read-only snapshot: it holds no "
               "queries, logs, indicators or credentials.</footer></body></html>")
    return "".join(out)


def lan_address() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))   # no packet is sent: this only picks the outgoing interface
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


class Server:
    """Serves render(snapshot()) at http://host:port/<token>/ (GET only). snapshot is called on every request."""

    def __init__(self, page_fn, lan: bool = False, port: int = 0):
        self.token = secrets.token_urlsafe(16)
        self.page_fn = page_fn
        self.lan = bool(lan)
        token, fn = self.token, page_fn
        self.hits = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def _deny(self, code=404):
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                if self.path.split("?")[0].rstrip("/") != "/" + token:
                    return self._deny()
                try:
                    body = fn().encode("utf-8")
                except Exception:
                    return self._deny(500)
                outer.hits += 1
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self._deny(405)

            do_PUT = do_DELETE = do_PATCH = do_POST

        self.httpd = ThreadingHTTPServer(("0.0.0.0" if lan else "127.0.0.1", int(port or 0)), H)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="artemis-dashboard", daemon=True)
        self.thread.start()
        self.started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def url(self) -> str:
        host = lan_address() if self.lan else "127.0.0.1"
        return f"http://{host}:{self.port}/{self.token}/"

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
