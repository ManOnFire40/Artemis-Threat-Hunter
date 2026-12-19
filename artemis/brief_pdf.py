"""A dark PDF in the app's palette from simple blocks: the management coverage report, the customer POC report
and the scheduled-hunts summary use it. Drawn with artemis.pdfwriter, so no dependency.

Blocks (tuples):
  ("h", text)                       section heading
  ("p", text)                       paragraph
  ("note", text)                    muted small paragraph
  ("bullets", [text, ...])
  ("tiles", [(value, label), ...])  big numbers in a row (up to 5)
  ("table", headers, rows, widths)  widths: fractions of the page width (sum 1)
  ("code", text)                    monospace block (a query)
  ("heat", columns, rows)           rows: [(label, [(fraction 0..1 or None, text), ...])]
"""
from datetime import datetime, timezone

from artemis.pdfwriter import MARGIN, PAGE_H, PAGE_W, PdfDoc, wrap
from artemis.report_pdf import (ACCENT_TEXT, BAND, BODY, CODE_BG, CYAN, FAINT, INDIGO, INK, LINE, MUTED, PAGE_BG,
                                PANEL, RAISED, ROW, _fit)

L, W = MARGIN, PAGE_W - 2 * MARGIN
HEAT_LOW = "#132341"


def _when() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _mix(a: str, b: str, t: float) -> str:
    pa = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    pb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * t):02x}" for x, y in zip(pa, pb))


class _Brief:
    def __init__(self, kicker: str, title: str, subtitle: str, footer: str):
        self.kicker, self.title, self.subtitle, self.footer = kicker, title, subtitle, footer
        self.doc = PdfDoc(title=title, footer=footer, page_top=lambda n: PAGE_H - (150 if n == 1 else 62),
                          decorate=self._decorate)

    def _decorate(self, n, total):
        d = self.doc
        d.rect(0, 0, PAGE_W, PAGE_H, fill=PAGE_BG)
        if n == 1:
            d.rect(0, PAGE_H - 122, PAGE_W, 122, fill=BAND)
            d.rect(0, PAGE_H - 124, PAGE_W, 2, fill=INDIGO)
            d.text(L, PAGE_H - 50, self.kicker.upper(), "bold", 8, CYAN, spacing=1.4)
            d.text(L, PAGE_H - 80, _fit(self.title, "bold", 20, W), "bold", 20, INK)
            d.text(L, PAGE_H - 101, _fit(self.subtitle, "regular", 9.5, W), "regular", 9.5, BODY)
        else:
            d.rect(0, PAGE_H - 30, PAGE_W, 30, fill=BAND)
            d.text(L, PAGE_H - 19, self.kicker.upper(), "bold", 7.5, CYAN, spacing=1.4)
            d.text(L + W, PAGE_H - 19, _fit(self.title, "regular", 8, W * 0.55), "regular", 8, BODY, align="right")
        d.line(L, MARGIN - 6, L + W, MARGIN - 6, LINE, 0.6)
        d.text(L, MARGIN - 18.5, f"Artemis Threat Hunter  ·  {self.footer}  ·  Generated {_when()}", "regular", 7.2, MUTED)
        d.text(L + W, MARGIN - 18.5, f"Page {n} of {total}", "bold", 7.2, INK, align="right")

    def lines(self, text, font="regular", size=9.5, color=BODY, indent=0, lead=1.45, x=None, width=None):
        d = self.doc
        for ln in wrap(str(text), font, size, (width or W) - indent):
            d.need(size * lead)
            d.y -= size * lead
            d.text((x if x is not None else L) + indent, d.y + size * 0.3, ln, font, size, color)

    def heading(self, text):
        d = self.doc
        d.need(46)
        d.y -= 18
        d.rect(L, d.y - 3, 3, 16, fill=CYAN)
        d.text(L + 10, d.y, text, "bold", 13, INK)
        d.y -= 8

    def tiles(self, items):
        d = self.doc
        items = items[:5]
        if not items:
            return
        gap = 8
        w = (W - gap * (len(items) - 1)) / len(items)
        d.need(70)
        top = d.y - 6
        for i, (value, label) in enumerate(items):
            x = L + i * (w + gap)
            d.rect(x, top - 60, w, 60, fill=RAISED, radius=6)
            d.text(x + 10, top - 26, _fit(str(value), "bold", 18, w - 20), "bold", 18, ACCENT_TEXT)
            lines = wrap(str(label), "regular", 8, w - 20)
            if len(lines) > 2:
                lines = [lines[0], _fit(" ".join(lines[1:]), "regular", 8, w - 20)]
            for k, ln in enumerate(lines):
                d.text(x + 10, top - 40 - 10 * k, ln, "regular", 8, MUTED)
        d.y = top - 68

    def table(self, headers, rows, widths):
        d = self.doc
        cols = [L + sum(widths[:i]) * W for i in range(len(widths))]
        cw = [w * W - 8 for w in widths]

        def header():
            d.need(20)
            d.y -= 16
            d.rect(L, d.y - 4, W, 16, fill=RAISED)
            for x, h, w in zip(cols, headers, cw):
                d.text(x + 4, d.y + 1, _fit(h, "bold", 7.8, w), "bold", 7.8, INK)
            d.y -= 4

        header()
        for n, row in enumerate(rows):
            cells = [wrap(str(c if c is not None else ""), "regular", 8, w)[:6] or [""] for c, w in zip(row, cw)]
            h = 11 * max(len(c) for c in cells) + 5
            if d.need(h):
                header()
            d.rect(L, d.y - h, W, h, fill=PANEL if n % 2 else ROW)
            for x, c in zip(cols, cells):
                for k, ln in enumerate(c):
                    d.text(x + 4, d.y - 10 - 11 * k, ln, "regular", 8, BODY)
            d.y -= h
        d.y -= 6

    def code(self, text):
        d = self.doc
        lines = []
        for raw in str(text).split("\n")[:40]:
            lines += wrap(raw, "mono", 7.6, W - 16) or [""]
        lines = lines[:40]
        h = 10 * len(lines) + 10
        d.need(min(h, 300))
        d.rect(L, d.y - h, W, h, fill=CODE_BG, radius=4)
        for k, ln in enumerate(lines):
            d.text(L + 8, d.y - 12 - 10 * k, ln, "mono", 7.6, BODY)
        d.y -= h + 6

    def heat(self, columns, rows):
        d = self.doc
        label_w = 150
        cw = (W - label_w) / max(1, len(columns))
        d.need(22)
        d.y -= 14
        for i, c in enumerate(columns):
            d.text(L + label_w + i * cw + cw / 2, d.y, _fit(c, "bold", 7, cw - 2), "bold", 7, MUTED, align="center")
        d.y -= 4
        for label, cells in rows:
            d.need(17)
            d.y -= 16
            d.text(L, d.y + 4, _fit(label, "regular", 8, label_w - 8), "regular", 8, BODY)
            for i, (frac, txt) in enumerate(cells):
                x = L + label_w + i * cw
                fill = PANEL if frac is None else _mix(HEAT_LOW, CYAN, max(0.0, min(1.0, frac)))
                d.rect(x + 1, d.y, cw - 2, 14, fill=fill, radius=2)
                if txt:
                    d.text(x + cw / 2, d.y + 4, _fit(txt, "bold", 7, cw - 4), "bold", 7,
                           PAGE_BG if frac is not None and frac > 0.55 else INK, align="center")
        d.y -= 8

    def render(self, blocks) -> bytes:
        for b in blocks:
            kind = b[0]
            if kind == "h":
                self.heading(b[1])
            elif kind == "p":
                self.doc.y -= 3
                self.lines(b[1])
            elif kind == "note":
                self.doc.y -= 2
                self.lines(b[1], size=8, color=FAINT)
            elif kind == "bullets":
                for t in b[1]:
                    self.doc.need(14)
                    self.doc.circle(L + 4, self.doc.y - 9.5, 1.6, fill=CYAN)
                    self.lines(t, indent=12)
            elif kind == "tiles":
                self.tiles(b[1])
            elif kind == "table":
                self.table(b[1], b[2], b[3])
            elif kind == "code":
                self.code(b[1])
            elif kind == "heat":
                self.heat(b[1], b[2])
        d = self.doc
        d.need(30)
        d.y -= 18
        d.line(L, d.y + 3, L + W, d.y + 3, LINE, 0.6)
        d.y -= 12
        d.text(PAGE_W / 2, d.y, "END OF REPORT", "bold", 6.8, FAINT, align="center", spacing=1.4)
        return d.build()


def render(kicker: str, title: str, subtitle: str, blocks: list, footer: str = "") -> bytes:
    return _Brief(kicker, title, subtitle, footer or kicker).render(blocks)


def markdown(title: str, subtitle: str, blocks: list) -> str:
    """The same blocks as Markdown."""
    out = [f"# {title}", "", subtitle, ""]
    for b in blocks:
        kind = b[0]
        if kind == "h":
            out += [f"## {b[1]}", ""]
        elif kind in ("p", "note"):
            out += [b[1] if kind == "p" else f"_{b[1]}_", ""]
        elif kind == "bullets":
            out += [f"- {t}" for t in b[1]] + [""]
        elif kind == "tiles":
            out += [" · ".join(f"**{v}** {lab}" for v, lab in b[1]), ""]
        elif kind == "table":
            esc = lambda v: str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")
            out += ["| " + " | ".join(b[1]) + " |", "|" + "---|" * len(b[1])]
            out += ["| " + " | ".join(esc(c) for c in r) + " |" for r in b[2]] + [""]
        elif kind == "code":
            out += ["```", b[1], "```", ""]
        elif kind == "heat":
            out += ["| | " + " | ".join(b[1]) + " |", "|---|" + "---|" * len(b[1])]
            out += [f"| {label} | " + " | ".join(t or "" for _, t in cells) + " |" for label, cells in b[2]] + [""]
    return "\n".join(out).rstrip() + "\n"
