"""The designed PDF hunt report: a cover band with the verdict at a glance, then the summary, key findings,
the queries run, the evidence register and a timeline. Drawn with artemis.pdfwriter, so no dependency."""
import math

from artemis import cases as casemod
from artemis.pdfwriter import MARGIN, PAGE_H, PAGE_W, PdfDoc, text_width, wrap

L = MARGIN
W = PAGE_W - 2 * MARGIN
R = L + W

# The Artemis app's own dark palette (artemis/ui/style.css), so the report looks like the app.
PAGE_BG = "#0a0f1c"     # --bg
BAND = "#070b15"        # --well: cover band, running header, code blocks
PANEL = "#0f1729"       # --panel: zebra rows, cards
RAISED = "#131d33"      # --raised: tiles, callouts, table header
ROW = "#0c1324"         # the other zebra row
NAVY_RING = "#1a2640"
INDIGO = "#3b82f6"      # --accent
ACCENT_TEXT = "#8ab8ff"  # --accent-text
CYAN = "#22d3ee"
INK = "#e5e9f0"         # --text
BODY = "#c3cad6"        # --text-2
MUTED = "#8b95a7"       # --muted
FAINT = "#7a869c"       # --faint
LINE = "#1e2a44"        # --border
LINE_STRONG = "#2b3b5e"  # --border-strong
ON_COLOR = "#0a0f1c"    # text on a bright pill
CODE_BG = BAND
CODE_INK = BODY

TAG_COLORS = {  # colour, tint (the colour at about 12 % over the page)
    "true_positive": ("#f87171", "#22171f"),
    "false_positive": ("#34d399", "#0f2128"),
    "unreviewed": ("#f5b544", "#221f1e"),
}
KIND_COLORS = {"opened": "#60a5fa", "note": "#a78bfa", "evidence": CYAN, "status": MUTED,
               "renamed": MUTED, "removed": MUTED}
KIND_LABELS = {"opened": "CASE OPENED", "note": "ANALYST NOTE", "evidence": "EVIDENCE", "status": "STATUS",
               "renamed": "RENAMED", "removed": "REMOVED", "tag": "VERDICT"}

COVER_H = 214
HEADER_H = 26


def _fit(text: str, font: str, size: float, width: float) -> str:
    text = " ".join(str(text or "").split())
    if text_width(text, font, size) <= width:
        return text
    while text and text_width(text + "...", font, size) > width:
        text = text[:-1]
    return text.rstrip() + "..."


def _blend(color: str, amount: float, base: str = PAGE_BG) -> str:
    """Mix a #rrggbb colour into base (amount 0 = colour, 1 = base)."""
    c = [int(color[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(base[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(v + (w - v) * amount):02x}" for v, w in zip(c, b))


class _Report:
    def __init__(self, case: dict, include_false_positives: bool):
        self.case = case
        self.include_fp = include_false_positives
        self.c = casemod.counts(case)
        self.generated = casemod._when(casemod._now())
        self.queries = {q["id"]: q for q in case.get("queries", [])}
        self.evidence = case.get("evidence", [])
        self.labels = {e["id"]: f"E{i}" for i, e in enumerate(self.evidence, 1)}
        self.section_no = 0
        self.doc = PdfDoc(title=f"Hunt report: {case.get('name')}", footer="Artemis hunt report",
                          page_top=lambda n: PAGE_H - MARGIN if n == 1 else PAGE_H - HEADER_H - 30,
                          decorate=self._decorate)

    # ---------------------------------------------------------------- page furniture

    def _decorate(self, n: int, total: int):
        d = self.doc
        d.rect(0, 0, PAGE_W, PAGE_H, fill=PAGE_BG)
        if n > 1:
            d.rect(0, PAGE_H - HEADER_H, PAGE_W, HEADER_H, fill=BAND)
            self._gradient(0, PAGE_H - HEADER_H - 2, PAGE_W, 2)
            d.circle(L + 4, PAGE_H - HEADER_H / 2, 3.6, stroke=CYAN, line_width=1)
            d.circle(L + 4, PAGE_H - HEADER_H / 2, 1.2, fill=CYAN)
            w = d.text(L + 13, PAGE_H - HEADER_H / 2 - 2.8, "ARTEMIS", "bold", 7.5, CYAN, spacing=1.4)
            d.text(L + 19 + w, PAGE_H - HEADER_H / 2 - 2.8, "HUNT REPORT", "bold", 7.5, FAINT, spacing=1.4)
            d.text(R, PAGE_H - HEADER_H / 2 - 2.8, _fit(self.case.get("name"), "regular", 8, W * 0.55),
                   "regular", 8, BODY, align="right")
        d.line(L, MARGIN - 6, R, MARGIN - 6, LINE, 0.6)
        d.rect(L, MARGIN - 19, 6, 6, fill=INDIGO, radius=1.2)
        who = f"  ·  Prepared by {_fit(self.case['analyst'], 'regular', 7.2, 150)}" if self.case.get("analyst") else ""
        d.text(L + 11, MARGIN - 18.5, f"Artemis Threat Hunter  ·  Hunt report{who}  ·  Generated {self.generated}",
               "regular", 7.2, MUTED)
        d.text(R, MARGIN - 18.5, f"Page {n} of {total}", "bold", 7.2, INK, align="right")

    def _gradient(self, x, y, w, h, start=INDIGO, end=CYAN, steps=48):
        a = [int(start[i:i + 2], 16) for i in (1, 3, 5)]
        b = [int(end[i:i + 2], 16) for i in (1, 3, 5)]
        sw = w / steps
        for i in range(steps):
            t = i / (steps - 1)
            col = "#" + "".join(f"{round(p + (q - p) * t):02x}" for p, q in zip(a, b))
            self.doc.rect(x + i * sw, y, sw + 0.4, h, fill=col)

    def _pill(self, x, y, text, fill, color=ON_COLOR, size=7, font="bold", pad=5, h=13, stroke=None) -> float:
        """A rounded label with its lower-left at (x, y); returns its width."""
        w = text_width(text, font, size) + 2 * pad + (len(text) - 1) * 0.5
        self.doc.rect(x, y, w, h, fill=fill, stroke=stroke, radius=h / 2, line_width=0.6)
        self.doc.text(x + pad, y + (h - size * 0.72) / 2, text, font, size, color, spacing=0.5)
        return w

    # ---------------------------------------------------------------- cover

    def cover(self):
        d, case, c = self.doc, self.case, self.c
        top = PAGE_H
        lines = wrap(case.get("name") or "Untitled case", "bold", 24, W - 150)
        if len(lines) > 3:
            lines = lines[:2] + [_fit(" ".join(lines[2:]), "bold", 24, W - 150)]
        # The band grows with the title so the stat tiles never cover the subtitle lines.
        base = PAGE_H - max(COVER_H, 98 + 27 * len(lines) + 20 + (13 if case.get("campaign") else 0)
                            + (20 if case.get("analyst") else 0) + 44)
        d.rect(0, base, PAGE_W, PAGE_H - base, fill=BAND)
        # A target and an arrow: the Artemis mark, drawn large and faint on the right.
        cx, cy = PAGE_W - 78, top - 96
        d.clip(0, base, PAGE_W - 0.5, PAGE_H - base)
        for r in (22, 46, 70, 94):
            d.circle(cx, cy, r, stroke=NAVY_RING, line_width=1.3)
        d.line(cx - 104, cy, cx + 104, cy, NAVY_RING, 0.8)
        d.line(cx, cy - 104, cx, cy + 104, NAVY_RING, 0.8)
        d.circle(cx, cy, 5, fill=CYAN)
        tail = (cx - 150, cy + 58)  # the arrow flies in from the upper left, clear of the title
        dist = math.hypot(cx - tail[0], cy - tail[1])
        ux, uy = (cx - tail[0]) / dist, (cy - tail[1]) / dist
        tip = (cx - ux * 6, cy - uy * 6)
        d.line(tail[0], tail[1], tip[0] - ux * 8, tip[1] - uy * 8, CYAN, 1.4)
        px, py = -uy, ux
        d.polygon([tip, (tip[0] - ux * 12 + px * 4.5, tip[1] - uy * 12 + py * 4.5),
                   (tip[0] - ux * 12 - px * 4.5, tip[1] - uy * 12 - py * 4.5)], fill=CYAN)
        for k in (0, 5, 10):  # fletching
            bx, by = tail[0] + ux * k, tail[1] + uy * k
            for sgn in (1, -1):
                d.line(bx, by, bx - ux * 7 + sgn * px * 6, by - uy * 7 + sgn * py * 6, CYAN, 1)
        d.unclip()
        self._gradient(0, base, PAGE_W, 3.5)

        # Brand line
        d.circle(L + 5, top - 46, 5, stroke=CYAN, line_width=1.2)
        d.circle(L + 5, top - 46, 1.6, fill=CYAN)
        d.text(L + 16, top - 49, "ARTEMIS THREAT HUNTER", "bold", 8.5, CYAN, spacing=1.8)

        # Eyebrow and status
        y = top - 84
        w = d.text(L, y, "HUNT REPORT", "bold", 9, FAINT, spacing=2.2)
        closed = case.get("status") == "closed"
        self._pill(L + w + 12, y - 3.5, "CLOSED" if closed else "OPEN",
                   MUTED if closed else TAG_COLORS["false_positive"][0], size=6.8, h=13)

        # Title
        y -= 14
        for ln in lines:
            y -= 27
            d.text(L, y, ln, "bold", 24, INK)
        y -= 20
        meta = [f"Opened {casemod._when(case.get('created', ''))}", f"Generated {self.generated}"]
        if case.get("analyst"):
            y -= 4
            w = d.text(L, y, "ANALYST", "bold", 7, FAINT, spacing=1.2)
            d.text(L + w + 8, y, _fit(case["analyst"], "bold", 10.5, W - 160 - w), "bold", 10.5, ACCENT_TEXT)
            y -= 16
        d.text(L, y, "   ·   ".join(meta), "regular", 8.5, BODY)
        if case.get("campaign"):
            y -= 13
            d.text(L, y, _fit(f"Campaign: {case['campaign']}", "regular", 8.5, W - 150), "regular", 8.5, CYAN)

        # Stat tiles, straddling the band's lower edge
        tiles = [("QUERIES RUN", c["queries"], INDIGO), ("EVIDENCE", c["evidence"], INK),
                 ("TRUE POSITIVE", c["true_positive"], TAG_COLORS["true_positive"][0]),
                 ("FALSE POSITIVE", c["false_positive"], TAG_COLORS["false_positive"][0]),
                 ("NOT REVIEWED", c["unreviewed"], TAG_COLORS["unreviewed"][0])]
        gap, th = 9, 64
        tw = (W - gap * (len(tiles) - 1)) / len(tiles)
        ty = base - th + 26
        for i, (label, value, col) in enumerate(tiles):
            x = L + i * (tw + gap)
            d.rect(x + 1.2, ty - 2.2, tw, th, fill="#04070e", radius=7)
            d.rect(x, ty, tw, th, fill=RAISED, stroke=LINE_STRONG, radius=7)
            d.clip(x, ty, tw, th, 7)
            d.rect(x, ty + th - 3.5, tw, 3.5, fill=col)
            d.unclip()
            d.text(x + 12, ty + 25, str(value), "bold", 24, col)
            d.text(x + 12, ty + 11, label, "bold", 6.4, MUTED, spacing=0.7)
        self.doc.y = ty - 26
        self.verdict_bar()
        self.meta_grid()

    def verdict_bar(self):
        d, c = self.doc, self.c
        y = d.y
        d.text(L, y, "VERDICT BREAKDOWN", "bold", 7, MUTED, spacing=1)
        total = max(c["evidence"], 1)
        parts = [("true_positive", c["true_positive"]), ("false_positive", c["false_positive"]),
                 ("unreviewed", c["unreviewed"])]
        bar_y, bh = y - 16, 9
        d.rect(L, bar_y, W, bh, fill=RAISED, radius=bh / 2)
        if c["evidence"]:
            d.clip(L, bar_y, W, bh, bh / 2)
            x = L
            for tag, n in parts:
                if n:
                    seg = W * n / total
                    d.rect(x, bar_y, seg, bh, fill=TAG_COLORS[tag][0])
                    x += seg
            d.unclip()
        lx = L
        for tag, n in parts:
            pct = f" ({round(100 * n / total)}%)" if c["evidence"] else ""
            d.circle(lx + 3.5, bar_y - 12, 3.5, fill=TAG_COLORS[tag][0])
            lx += 11 + d.text(lx + 11, bar_y - 14.6, f"{n} {casemod.TAG_LABELS[tag].lower()}{pct}", "regular", 8, BODY) + 18
        d.y = bar_y - 30

    def meta_grid(self):
        d, case = self.doc, self.case
        cells = [("OPENED", casemod._when(case.get("created", ""))),
                 ("LAST CHANGE", casemod._when(case.get("modified", ""))),
                 ("ANALYST", case.get("analyst") or "Not set"),
                 ("CAMPAIGN", case.get("campaign") or "None")]
        cw = W / len(cells)
        y = d.y
        d.line(L, y + 6, R, y + 6, LINE, 0.6)
        for i, (k, v) in enumerate(cells):
            x = L + i * cw
            d.text(x, y - 8, k, "bold", 6.5, MUTED, spacing=0.8)
            d.text(x, y - 21, _fit(v, "regular", 8.8, cw - 10), "regular", 8.8, INK)
        d.line(L, y - 31, R, y - 31, LINE, 0.6)
        d.y = y - 36

    # ---------------------------------------------------------------- building blocks

    def section(self, title: str, subtitle: str = ""):
        d = self.doc
        self.section_no += 1
        d.need(76)  # a heading never sits alone at the foot of a page
        d.y -= 26
        num = f"{self.section_no:02d}"
        d.rect(L, d.y - 4, 22, 18, fill=INDIGO, radius=4)
        d.text(L + 11, d.y + 1, num, "bold", 8.5, "#ffffff", align="center")
        tw = d.text(L + 31, d.y, title, "bold", 15, INK)
        if subtitle:
            tw += 8 + d.text(L + 39 + tw, d.y + 0.5, subtitle, "regular", 8.5, MUTED)
        d.line(L + 41 + tw, d.y + 5, R, d.y + 5, LINE, 0.8)
        d.y -= 16

    def callout(self, text: str, color=INDIGO, tint=RAISED, size=10, font="regular", ink=BODY):
        d = self.doc
        lead = size * 1.5
        lines = wrap(text, font, size, W - 30)
        i = 0
        while i < len(lines):
            d.need(lead + 20)
            room = max(int((d.y - d.bottom - 20) // lead), 1)
            chunk = lines[i:i + room]
            h = len(chunk) * lead + 18
            d.rect(L, d.y - h, W, h, fill=tint, radius=6)
            d.clip(L, d.y - h, W, h, 6)
            d.rect(L, d.y - h, 3.5, h, fill=color)
            d.unclip()
            y = d.y - 9
            for ln in chunk:
                y -= lead
                d.text(L + 18, y + size * 0.35, ln, font, size, ink)
            d.y -= h
            i += len(chunk)
        d.y -= 6

    def evidence_card(self, e: dict, limit: int = 40):
        d = self.doc
        tag = e.get("tag") if e.get("tag") in TAG_COLORS else "unreviewed"
        col, tint = TAG_COLORS[tag]
        q = self.queries.get(e.get("query_id"))
        pairs = casemod._key_values(e, limit)
        est = 34 + (18 if e.get("note") else 0) + sum(
            8 + 11.5 * max(len(wrap(str(v), "mono", 7.9, W - 120)), 1) for _, v in pairs)
        d.need(min(est, 420))  # keep a card on one page when it fits
        d.y -= 6
        hh = 28
        top = d.y
        d.rect(L, top - hh, W, hh, fill=tint, radius=6)
        d.rect(L, top - hh, W, 6, fill=tint)  # square the lower corners where the rows join
        d.clip(L, top - hh, W, hh, 6)
        d.rect(L, top - hh, 3.5, hh, fill=col)
        d.unclip()
        x = L + 14
        x += self._pill(x, top - hh / 2 - 6.5, self.labels.get(e["id"], "E"), LINE_STRONG, INK, size=7) + 6
        x += self._pill(x, top - hh / 2 - 6.5, casemod.TAG_LABELS[tag].upper(), col, size=6.6) + 9
        title = q["title"] if q else "Added by hand"
        d.text(x, top - hh / 2 - 3.3, _fit(title, "bold", 9.5, R - x - 10), "bold", 9.5, INK)
        d.y = top - hh
        if e.get("note"):
            self._card_row([(None, e["note"])], col, note=True)
        self._card_row(pairs, col)
        d.line(L, d.y, R, d.y, LINE, 0.6)
        d.y -= 10

    def _card_row(self, pairs, col, note=False):
        d = self.doc
        lw = 96
        for i, (k, v) in enumerate(pairs):
            if note:
                font, size, x0, width = "italic", 8.8, L + 14, W - 26
                lines = wrap("Analyst note: " + str(v), font, size, width)
            else:
                font, size, x0, width = "mono", 7.9, L + 14 + lw, W - lw - 24
                lines = wrap(str(v), font, size, width) or [""]
            lead = size * 1.45
            j = 0
            while j < len(lines):
                d.need(lead + 8)
                room = max(int((d.y - d.bottom - 8) // lead), 1)
                chunk = lines[j:j + room]
                h = len(chunk) * lead + 8
                fill = ROW if note else (PANEL if i % 2 == 0 else ROW)
                d.rect(L, d.y - h, W, h, fill=fill)
                d.rect(L, d.y - h, 3.5, h, fill=_blend(col, 0.55))
                d.line(R, d.y, R, d.y - h, LINE, 0.6)
                y = d.y - 4
                if j == 0 and k is not None:
                    d.text(L + 14, y - lead + size * 0.35, _fit(k, "bold", 7.8, lw - 10), "bold", 7.8, MUTED)
                for ln in chunk:
                    y -= lead
                    d.text(x0, y + size * 0.35, ln, font, size, BODY if note else INK)
                d.y -= h
                j += len(chunk)

    def code_block(self, text: str, size: float = 7.9):
        d = self.doc
        lead = size * 1.5
        lines = wrap(text or "(no query text)", "mono", size, W - 28)
        i = 0
        first = True
        while i < len(lines):
            d.need(lead + 34 if first else lead + 20)
            head = 16 if first else 0
            room = max(int((d.y - d.bottom - 20 - head) // lead), 1)
            chunk = lines[i:i + room]
            h = len(chunk) * lead + 18 + head
            d.rect(L, d.y - h, W, h, fill=CODE_BG, stroke=LINE, radius=6)
            y = d.y - 8
            if first:
                d.circle(L + 14, y - 3, 2.4, fill="#f87171")
                d.circle(L + 22, y - 3, 2.4, fill="#fbbf24")
                d.circle(L + 30, y - 3, 2.4, fill="#34d399")
                d.text(R - 12, y - 5.5, "QUERY", "bold", 6.5, CYAN, align="right", spacing=1.2)
                y -= head
            for ln in chunk:
                y -= lead
                d.text(L + 14, y + size * 0.35, ln, "mono", size, CODE_INK)
            d.y -= h + 3
            i += len(chunk)
            first = False
        d.y -= 6

    # ---------------------------------------------------------------- sections

    def summary(self):
        self.section("Executive summary")
        text = self.case.get("summary") or "No summary written yet."
        self.callout(text, size=10.2)

    def findings(self):
        tps = [e for e in self.evidence if e.get("tag") == "true_positive"]
        self.section("Key findings", f"{len(tps)} confirmed" if tps else "")
        if not tps:
            self.callout("No evidence is marked as a true positive.", MUTED, PANEL, 9.5, "italic", MUTED)
        for e in tps:
            self.evidence_card(e, 12)

    def queries_run(self):
        d = self.doc
        qs = self.case.get("queries", [])
        self.section("Queries run", f"{len(qs)} {'query' if len(qs) == 1 else 'queries'}")
        if not qs:
            self.callout("No query results were saved to this case.", MUTED, PANEL, 9.5, "italic", MUTED)
        for q in qs:
            saved = sum(1 for e in self.evidence if e.get("query_id") == q["id"])
            d.need(110)
            d.y -= 8
            x = L
            if q.get("technique_id"):
                x += self._pill(L, d.y - 3.5, q["technique_id"], "#14233f", ACCENT_TEXT, 7.4, "mono-bold", h=14,
                                stroke=LINE_STRONG) + 8
            d.text(x, d.y, _fit(q.get("title"), "bold", 11.5, R - x), "bold", 11.5, INK)
            if q.get("technique_name"):
                d.y -= 14
                d.text(L, d.y, _fit(q["technique_name"], "regular", 8.5, W), "regular", 8.5, MUTED)
            d.y -= 22
            cells = [("PLATFORM", q.get("platform_label") or "-"), ("TIME RANGE", q.get("window_label") or "-"),
                     ("RAN", casemod._when(q.get("ran", "")) or "-"),
                     ("HITS", f"{q.get('count')} returned, {saved} saved")]
            cw = W / 4
            for i, (k, v) in enumerate(cells):
                cx = L + i * cw
                d.text(cx, d.y + 8, k, "bold", 6.3, MUTED, spacing=0.7)
                d.text(cx, d.y - 4, _fit(v, "regular", 8.6, cw - 8), "regular", 8.6, INK)
            d.y -= 16
            self.code_block(q.get("query") or "")

    def evidence_register(self):
        d = self.doc
        shown = [e for e in self.evidence if self.include_fp or e.get("tag") != "false_positive"]
        self.section("Evidence", f"{len(shown)} item{'s' if len(shown) != 1 else ''}")
        if not shown:
            self.callout("No evidence saved.", MUTED, PANEL, 9.5, "italic", MUTED)
            return
        cols = [("ID", 34), ("VERDICT", 92), ("SOURCE", 128), ("DETAIL", W - 254)]

        def header():
            d.rect(L, d.y - 20, W, 20, fill=RAISED, radius=5)
            d.rect(L, d.y - 20, W, 5, fill=RAISED)
            x = L
            for name, w in cols:
                d.text(x + 9, d.y - 13, name, "bold", 6.6, MUTED, spacing=0.9)
                x += w
            d.y -= 20

        d.need(60)
        header()
        for i, e in enumerate(shown):
            q = self.queries.get(e.get("query_id"))
            detail = "  ·  ".join(str(v) for k, v in casemod._key_values(e, 6) if k not in ("_time",))[:400]
            dl = wrap(detail, "regular", 7.8, cols[3][1] - 16)[:2] or [""]
            if len(dl) == 2 and len(wrap(detail, "regular", 7.8, cols[3][1] - 16)) > 2:
                dl[1] = _fit(dl[1] + " ...", "regular", 7.8, cols[3][1] - 16)
            h = max(len(dl) * 11 + 10, 24)
            if d.need(h):
                header()
            d.rect(L, d.y - h, W, h, fill=PANEL if i % 2 == 0 else ROW)
            d.line(L, d.y - h, R, d.y - h, LINE, 0.5)
            tag = e.get("tag") if e.get("tag") in TAG_COLORS else "unreviewed"
            col, tint = TAG_COLORS[tag]
            mid = d.y - h / 2
            d.text(L + 9, mid - 3, self.labels[e["id"]], "bold", 8.2, INK)
            d.circle(L + cols[0][1] + 13, mid, 3.2, fill=col)
            d.text(L + cols[0][1] + 21, mid - 2.9, casemod.TAG_LABELS[tag], "bold", 7.8, col)
            sx = L + cols[0][1] + cols[1][1]
            d.text(sx + 9, mid - 2.9, _fit(q["title"] if q else "Added by hand", "regular", 7.8, cols[2][1] - 14),
                   "regular", 7.8, BODY)
            dx = sx + cols[2][1]
            y = d.y - 5 - (h - 10 - len(dl) * 11) / 2
            for ln in dl:
                y -= 11
                d.text(dx + 9, y + 2.6, ln, "regular", 7.8, INK)
            d.y -= h
        d.y -= 8
        rest = [e for e in shown if e.get("tag") != "true_positive"]
        if rest:
            d.need(80)
            d.y -= 14
            d.text(L, d.y, "OTHER EVIDENCE IN DETAIL", "bold", 7.2, MUTED, spacing=1)
            d.text(R, d.y, "Confirmed findings are detailed in Key findings", "italic", 7.5, FAINT, align="right")
            d.y -= 4
            for e in rest:
                self.evidence_card(e, 40)

    def timeline(self):
        d = self.doc
        entries = casemod.timeline(self.case)
        self.section("Timeline", f"{len(entries)} event{'s' if len(entries) != 1 else ''}")
        if not entries:
            self.callout("Nothing yet.", MUTED, PANEL, 9.5, "italic", MUTED)
            return
        rail = L + 86
        tx, tw = rail + 16, R - rail - 16
        d.y -= 4
        for i, t in enumerate(entries):
            kind = t.get("kind", "")
            text = t.get("text", "")
            if kind == "tag":
                tag = next((k for k, v in casemod.TAG_LABELS.items() if text.endswith(v.lower())), "unreviewed")
                col = TAG_COLORS[tag][0]
            else:
                col = KIND_COLORS.get(kind, MUTED)
            lines = wrap(text, "regular", 8.8, tw)[:6]
            h = 12 + len(lines) * 12.5 + 10
            d.need(h)
            top = d.y
            at = t.get("at", "")
            d.text(rail - 14, top - 9, at[:10], "bold", 8, INK, align="right")
            d.text(rail - 14, top - 19.5, (at[11:16] + " UTC") if len(at) >= 16 else "", "regular", 7.4, MUTED,
                   align="right")
            last = i == len(entries) - 1
            d.line(rail, top + (0 if i else -6), rail, top - (8 if last else h), LINE_STRONG, 1.4)
            d.circle(rail, top - 6.5, 4.6, fill=col, stroke=PAGE_BG, line_width=1.6)
            d.text(tx, top - 9, KIND_LABELS.get(kind, kind.upper() or "EVENT"), "bold", 6.4, col, spacing=0.9)
            y = top - 12
            for ln in lines:
                y -= 12.5
                d.text(tx, y + 2.8, ln, "regular", 8.8, INK)
            d.y -= h

    def closing(self):
        d = self.doc
        d.need(40)
        d.y -= 18
        mid = PAGE_W / 2
        d.line(L, d.y + 3, mid - 50, d.y + 3, LINE, 0.6)
        d.line(mid + 50, d.y + 3, R, d.y + 3, LINE, 0.6)
        d.text(mid, d.y, "END OF REPORT", "bold", 6.8, FAINT, align="center", spacing=1.4)

    def render(self) -> bytes:
        self.cover()
        self.summary()
        self.findings()
        self.queries_run()
        self.evidence_register()
        self.timeline()
        self.closing()
        return self.doc.build()


def render(case: dict, include_false_positives: bool = True) -> bytes:
    return _Report(case, include_false_positives).render()
