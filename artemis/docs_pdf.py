"""The documentation as a PDF: a dark cover with the Artemis bow-and-arrow mark, a table of contents, then every
section of the in-app Docs tab (artemis/ui/docs.html) with its screenshots, on dark pages with a running header
and page numbers.

    py -m artemis --docs-pdf "Artemis Threat Hunter — Documentation.pdf" [--docs-author NAME]

The page is printed by Chromium through Playwright when it is installed (a build-time tool, not a dependency of
the app). build_html() needs nothing beyond Python, so the layout can be tested anywhere.
"""
import datetime as _dt
import html as _html
import os
import re
from pathlib import Path

from artemis.exporter import UI_DIR, render_docs

TITLE = "Artemis Threat Hunter — Documentation"

# The app's own mark (artemis/ui/index.html .brand-mark): a bow with its string and a nocked arrow.
LOGO_PATHS = (
    '<path d="M9 4c7 3 11 8 11 12s-4 9-11 12" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/>'
    '<path d="M9 4v24" fill="none" stroke="currentColor" stroke-width="1.2" opacity=".55"/>'
    '<path d="M4 16h22m0 0-4-3.5m4 3.5-4 3.5" fill="none" stroke="currentColor" stroke-width="2.2" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
)


def logo_svg(size: str = "28px", color: str = "#3b82f6", extra: str = "") -> str:
    return (f'<svg viewBox="0 0 32 32" width="{size}" height="{size}" style="color:{color};{extra}" '
            f'aria-hidden="true">{LOGO_PATHS}</svg>')


# Same palette as the app's dark theme (artemis/ui/style.css :root).
CSS = """
@page { size: A4; margin: 20mm 0 17mm 0; }
:root {
  --bg: #0a0f1c; --panel: #0f1729; --raised: #131d33; --border: #1e2a44; --border-strong: #2b3b5e;
  --accent: #3b82f6; --accent-text: #8ab8ff; --cyan: #22d3ee; --text: #e5e9f0; --text-2: #c3cad6;
  --muted: #8b95a7; --well: #070b15; --green: #34d399; --amber: #f5b544; --red: #f87171;
}
* { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
html, body { margin: 0; background: var(--bg); color: var(--text-2);
  font: 10.2pt/1.6 "Segoe UI", Inter, "Helvetica Neue", Arial, sans-serif; }
.cover { position: relative; height: 259mm; padding: 0 20mm; overflow: hidden; page-break-after: always;
  background: radial-gradient(120% 80% at 85% 18%, #13254a 0%, #0a0f1c 55%) var(--bg); }
.cover .rings { position: absolute; right: -40mm; top: 0; width: 150mm; height: 150mm; opacity: .9; }
.cover .brand { position: absolute; top: 8mm; left: 20mm; display: flex; align-items: center; gap: 10px;
  color: var(--cyan); font-weight: 700; letter-spacing: .22em; font-size: 9pt; }
.cover .mark { position: absolute; left: 20mm; top: 70mm; filter: drop-shadow(0 0 18px rgba(59,130,246,.55)); }
.cover h1 { position: absolute; left: 20mm; right: 20mm; top: 114mm; margin: 0; color: #fff; font-size: 34pt;
  line-height: 1.12; font-weight: 700; letter-spacing: -0.01em; }
.cover h1 span { color: var(--accent); }
.cover .sub { position: absolute; left: 20mm; right: 40mm; top: 157mm; color: var(--text-2); font-size: 12.5pt; }
.cover .bar { position: absolute; left: 0; right: 0; bottom: 34mm; height: 3px;
  background: linear-gradient(90deg, var(--accent), var(--cyan)); }
.cover .meta { position: absolute; left: 20mm; bottom: 12mm; display: flex; gap: 14mm; }
.cover .meta div { font-size: 8pt; letter-spacing: .14em; color: var(--muted); font-weight: 700; }
.cover .meta b { display: block; margin-top: 3px; font-size: 10.5pt; letter-spacing: 0; color: var(--text); font-weight: 600; }
.cover .video { top: 174mm; font-size: 11pt; }
.cover .video a { color: var(--accent); text-decoration: none; font-weight: 600; }
.cover .pills { position: absolute; left: 20mm; top: 186mm; display: flex; flex-wrap: wrap; gap: 6px; max-width: 150mm; }
.cover .pills span { border: 1px solid var(--border-strong); background: rgba(19,29,51,.8); color: var(--text-2);
  border-radius: 999px; padding: 2px 10px; font-size: 8.5pt; }

main { padding: 0 18mm; }
.toc { page-break-after: always; padding-top: 4mm; }
.toc h2 { border: 0; }
.toc ol { list-style: none; margin: 0; padding: 0; columns: 2; column-gap: 12mm; }
.toc li { break-inside: avoid; margin: 0 0 3.2mm; }
.toc a { color: var(--text); text-decoration: none; font-weight: 600; }
.toc .n { display: inline-block; min-width: 9mm; color: var(--accent); font-weight: 700; font-variant-numeric: tabular-nums; }
.toc ul { list-style: none; margin: 1mm 0 0 9mm; padding: 0; }
.toc ul li { margin: 0 0 .8mm; }
.toc ul a { color: var(--muted); font-weight: 400; font-size: 9pt; }

section { break-before: page; }
section:first-of-type { break-before: auto; }
h2 { display: flex; align-items: center; gap: 10px; margin: 2mm 0 5mm; padding-bottom: 3mm; color: #fff;
  font-size: 20pt; font-weight: 700; border-bottom: 1px solid var(--border); break-after: avoid; }
h2 .num { display: inline-flex; align-items: center; justify-content: center; min-width: 26px; height: 22px;
  padding: 0 5px; border-radius: 6px; background: var(--accent); color: #fff; font-size: 9.5pt; }
h3 { color: var(--text); font-size: 12.5pt; margin: 6mm 0 2mm; break-after: avoid; }
h3::before { content: ""; display: inline-block; width: 3px; height: 11pt; margin-right: 8px; vertical-align: -1.5pt;
  background: var(--cyan); border-radius: 2px; }
h4 { color: var(--text); margin: 4mm 0 1mm; break-after: avoid; }
p, ul, ol { margin: 0 0 2.6mm; }
li { margin-bottom: 1mm; }
b, strong { color: var(--text); }
a { color: var(--accent-text); text-decoration: none; }
code { font-family: "Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace; font-size: .9em; color: var(--text);
  background: var(--well); border: 1px solid var(--border); border-radius: 4px; padding: 0 4px; }
pre { font-family: "Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace; font-size: 8.4pt; color: var(--text);
  background: var(--well); border: 1px solid var(--border); border-radius: 6px; padding: 3mm 4mm; white-space: pre-wrap;
  word-break: break-all; break-inside: avoid; }
pre code { background: none; border: 0; padding: 0; }
kbd { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: .85em; padding: 0 5px; color: var(--text);
  border: 1px solid var(--border-strong); border-bottom-width: 2px; border-radius: 4px; background: var(--raised); }
table { width: 100%; border-collapse: collapse; margin: 2mm 0 4mm; font-size: 9pt; break-inside: auto; }
th { text-align: left; color: var(--muted); font-size: 7.8pt; letter-spacing: .08em; text-transform: uppercase;
  background: var(--raised); padding: 2mm 3mm; }
td { padding: 2mm 3mm; border-bottom: 1px solid var(--border); vertical-align: top; }
tr:nth-child(even) td { background: var(--panel); }
figure { margin: 3mm 0 5mm; break-inside: avoid; background: var(--panel); border: 1px solid var(--border);
  border-radius: 8px; padding: 2.5mm; }
figure img { display: block; width: 100%; height: auto; border-radius: 5px; border: 1px solid var(--border-strong); }
figcaption { margin-top: 2mm; color: var(--muted); font-size: 8.6pt; }
figcaption b { color: var(--text-2); }
.doc-lead { font-size: 11.5pt; color: var(--text-2); }
.doc-note { border-left: 3px solid var(--accent); background: rgba(59,130,246,.12); padding: 2mm 4mm;
  border-radius: 0 6px 6px 0; }
.doc-warn { border-left-color: var(--amber); background: rgba(245,181,68,.1); }
.doc-pill { display: inline-block; font-size: 7.8pt; padding: 0 7px; border-radius: 999px; border: 1px solid currentColor;
  line-height: 1.6; vertical-align: 1px; }
.doc-verified { color: var(--green); } .doc-docs { color: var(--amber); } .doc-env { color: var(--accent-text); }
.end { margin: 12mm 0 0; text-align: center; color: var(--muted); font-size: 8pt; letter-spacing: .2em; }
"""

HEADER = """<div style="position:absolute;top:0;left:0;right:0;height:20mm;background:#0a0f1c;
  -webkit-print-color-adjust:exact;font-family:'Segoe UI',Arial,sans-serif;">
  <div style="position:absolute;left:18mm;right:18mm;top:7mm;display:flex;align-items:center;gap:6px;
    font-size:7.5pt;letter-spacing:.16em;font-weight:700;color:#22d3ee;">
    {logo}<span>ARTEMIS</span><span style="color:#8b95a7">THREAT HUNTER</span>
    <span style="margin-left:auto;letter-spacing:.04em;font-weight:400;color:#8b95a7">Documentation</span>
  </div>
  <div style="position:absolute;left:0;right:0;top:15mm;height:1.5px;background:linear-gradient(90deg,#3b82f6,#22d3ee)"></div>
</div>"""

FOOTER = """<div style="position:absolute;bottom:0;left:0;right:0;height:17mm;background:#0a0f1c;
  -webkit-print-color-adjust:exact;font-family:'Segoe UI',Arial,sans-serif;">
  <div style="position:absolute;left:18mm;right:18mm;top:5mm;height:1px;background:#1e2a44"></div>
  <div style="position:absolute;left:18mm;right:18mm;top:8mm;display:flex;font-size:7.2pt;color:#8b95a7;">
    <span>{footer}</span>
    <span style="margin-left:auto;color:#e5e9f0;font-weight:700">Page <span class="pageNumber"></span> of
      <span class="totalPages"></span></span>
  </div>
</div>"""

_SECTION = re.compile(r'<section id="([^"]+)">\s*<h2>(.*?)</h2>', re.S)
_H3 = re.compile(r'<h3 id="([^"]+)">(.*?)</h3>', re.S)


def _strip(s: str) -> str:
    return _html.unescape(re.sub(r"<[^>]+>", "", s)).strip()


def toc(docs: str) -> list[dict]:
    """[{id, title, subs: [(id, title)]}] for every section, in order."""
    out = []
    parts = _SECTION.split(docs)
    # parts: [before, id1, title1, body1, id2, title2, body2, ...]
    for i in range(1, len(parts), 3):
        sid, title, body = parts[i], parts[i + 1], parts[i + 2]
        body = body.split("</section>", 1)[0]
        out.append({"id": sid, "title": _strip(title), "subs": [(h, _strip(t)) for h, t in _H3.findall(body)]})
    return out


VIDEO_URL = "https://youtu.be/q-vSnNs-37o"


def build_html(ui_dir: Path = UI_DIR, author: str = "", date: str | None = None) -> str:
    """The whole documentation as one self-contained HTML page (screenshots inlined) ready to print."""
    docs = render_docs(ui_dir)
    docs = re.sub(r"<!--.*?-->", "", docs, flags=re.S)
    entries = toc(docs)
    n = {e["id"]: i for i, e in enumerate(entries, 1)}
    docs = _SECTION.sub(lambda m: f'<section id="{m.group(1)}"><h2><span class="num">{n[m.group(1)]:02d}</span>'
                                  f'{m.group(2)}</h2>', docs)
    date = date or _dt.date.today().strftime("%d %B %Y").lstrip("0")
    shots = len(re.findall(r"<img ", docs))
    items = []
    for i, e in enumerate(entries, 1):
        subs = "".join(f'<li><a href="#{h}">{_html.escape(t)}</a></li>' for h, t in e["subs"])
        items.append(f'<li><a href="#{e["id"]}"><span class="n">{i:02d}</span>{_html.escape(e["title"])}</a>'
                     + (f"<ul>{subs}</ul>" if subs else "") + "</li>")
    rings = ('<svg class="rings" viewBox="0 0 200 200" aria-hidden="true">'
             + "".join(f'<circle cx="100" cy="100" r="{r}" fill="none" stroke="#1c2a48" stroke-width="1.1"/>'
                       for r in (24, 48, 72, 96))
             + '<path d="M0 100H200M100 0V200" stroke="#1c2a48" stroke-width=".8"/>'
             '<circle cx="100" cy="100" r="5" fill="#22d3ee"/></svg>')
    meta = [("VERSION", "Docs tab, " + date), ("SECTIONS", str(len(entries))), ("SCREENSHOTS", str(shots))]
    if author:
        meta.insert(0, ("PREPARED BY", author))
    pills = ["MITRE ATT&CK", "17 query platforms", "Sigma and YARA", "Threat actors", "Hunt plans", "Cases and reports",
             "Offline"]
    cover = (
        '<div class="cover">' + rings
        + '<div class="mark">' + logo_svg("38mm", "#3b82f6") + "</div>"
        + "<h1>Artemis <span>Threat Hunter</span><br>Documentation</h1>"
        + '<p class="sub">How every feature works: from a MITRE ATT&amp;CK technique to ready-to-copy hunting '
          "queries, rules, hunt plans, cases and reports.</p>"
        + f'<p class="sub video">Video walkthrough: <a href="{VIDEO_URL}">{VIDEO_URL}</a></p>'
        + '<div class="pills">' + "".join(f"<span>{_html.escape(p)}</span>" for p in pills) + "</div>"
        + '<div class="bar"></div><div class="meta">'
        + "".join(f"<div>{k}<b>{_html.escape(v)}</b></div>" for k, v in meta) + "</div></div>"
    )
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<title>{_html.escape(TITLE)}</title><style>{CSS}</style></head><body>"
            + cover
            + '<main><div class="toc"><h2>Contents</h2><ol>' + "".join(items) + "</ol></div>"
            + docs + '<p class="end">END OF DOCUMENTATION</p></main></body></html>')


def render_pdf(out: Path, ui_dir: Path = UI_DIR, author: str = "", date: str | None = None) -> Path:
    """Print build_html() to `out` with Chromium (Playwright). ARTEMIS_CHROMIUM may name the browser binary."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the machine
        raise RuntimeError("the documentation PDF needs Playwright: pip install playwright, then "
                           "python -m playwright install chromium") from exc
    page_html = build_html(ui_dir, author, date)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        exe = os.environ.get("ARTEMIS_CHROMIUM")
        browser = p.chromium.launch(**({"executable_path": exe} if exe else {}))
        try:
            pg = browser.new_page()
            pg.set_content(page_html, wait_until="load")
            footer = TITLE + (f"  ·  {author}" if author else "")
            pg.pdf(path=str(out), format="A4", print_background=True, display_header_footer=True,
                   header_template=HEADER.format(logo=logo_svg("11px", "#22d3ee")),
                   footer_template=FOOTER.format(footer=_html.escape(footer)),
                   margin={"top": "20mm", "bottom": "17mm", "left": "0", "right": "0"})
        finally:
            browser.close()
    return out
