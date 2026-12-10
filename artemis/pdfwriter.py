"""A small PDF writer for reports: Helvetica and Courier (the standard 14 fonts, nothing embedded), A4 pages,
word wrap, headings, paragraphs, bullets and shaded code blocks, with page numbers, plus drawing primitives
(filled or rounded rectangles, lines, circles) for designed layouts. No dependency beyond Python.

Text is written in WinAnsi (Latin-1): a character outside it prints as "?"."""
import zlib

# Glyph widths (1/1000 em) of characters 32-126, then 160-255, from the fonts' AFM metrics.
_HELVETICA = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
    556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 278,
    333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556, 537, 278, 333,
    333, 365, 556, 834, 834, 834, 611, 667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722,
    722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 500, 556,
    556, 556, 556, 278, 278, 278, 278, 556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
)
_HELVETICA_BOLD = (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611,
    611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, 278,
    333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 611, 556, 278, 333,
    333, 365, 556, 834, 834, 834, 611, 722, 722, 722, 722, 722, 722, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722,
    722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 556, 556,
    556, 556, 556, 278, 278, 278, 278, 611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556,
)

PAGE_W, PAGE_H = 595.28, 841.89  # A4 in points
MARGIN = 54
FONTS = {"regular": "F1", "bold": "F2", "mono": "F3", "italic": "F4", "mono-bold": "F5"}
_INK = "0.11 0.13 0.18"
_MUTED = "0.42 0.45 0.52"
_ACCENT = "0.15 0.39 0.92"


def _code(ch: str) -> int:
    o = ord(ch)
    return o if 32 <= o <= 126 or 160 <= o <= 255 else 63


def _glyph_width(o: int, font: str) -> float:
    if font in ("mono", "mono-bold"):
        return 600
    table = _HELVETICA_BOLD if font == "bold" else _HELVETICA
    return table[o - 32] if o <= 126 else table[95 + o - 160]


def rgb(color) -> str:
    """A colour for the content stream: an "r g b" string as is, or (r, g, b) in 0-1, or "#rrggbb"."""
    if isinstance(color, str):
        if color.startswith("#") and len(color) == 7:
            return " ".join(f"{int(color[i:i + 2], 16) / 255:.3f}" for i in (1, 3, 5))
        return color
    return " ".join(f"{c:.3f}" for c in color)


def text_width(text: str, font: str, size: float) -> float:
    return sum(_glyph_width(_code(c), font) for c in text) * size / 1000


def _escape(text: str) -> str:
    out = []
    for c in text:
        o = _code(c)
        ch = chr(o)
        if ch in "()\\":
            out.append("\\" + ch)
        elif o > 126:
            out.append("\\%03o" % o)
        else:
            out.append(ch)
    return "".join(out)


def wrap(text: str, font: str, size: float, width: float) -> list[str]:
    """Lines of at most `width` points: breaks at spaces, and inside a word only when it is wider than a line."""
    lines = []
    for para in (text or "").replace("\t", "    ").split("\n"):
        if not para:
            lines.append("")
            continue
        line = ""
        for word in para.split(" "):
            cand = word if not line else line + " " + word
            if text_width(cand, font, size) <= width:
                line = cand
                continue
            if line:
                lines.append(line)
                line = ""
            while text_width(word, font, size) > width:  # a long token (a hash, a path, a query): split it
                cut = len(word)
                while cut > 1 and text_width(word[:cut], font, size) > width:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            line = word
        lines.append(line)
    return lines


class PdfDoc:
    """Lay text out top to bottom; build() returns the PDF bytes."""

    def __init__(self, title: str = "", footer: str = "", page_top=None, decorate=None):
        """page_top(n) gives the y where content starts on page n (default PAGE_H - MARGIN); decorate(n, total)
        returns drawing operators added under each page's content (headers, footers), and replaces the footer."""
        self.title = title
        self.footer = footer
        self.page_top = page_top
        self.decorate = decorate
        self.pages: list[list[str]] = []
        self.y = 0.0
        self._new_page()

    @property
    def width(self) -> float:
        return PAGE_W - 2 * MARGIN

    def _new_page(self):
        self.pages.append([])
        self.y = self.page_top(len(self.pages)) if self.page_top else PAGE_H - MARGIN

    def _need(self, h: float) -> bool:
        if self.y - h < MARGIN + 18:
            self._new_page()
            return True
        return False

    need = _need

    @property
    def bottom(self) -> float:
        return MARGIN + 18

    def _text(self, x, y, text, font, size, color=_INK):
        self.pages[-1].append(f"BT {rgb(color)} rg 0 Tc /{FONTS[font]} {size:g} Tf {x:.2f} {y:.2f} Td ({_escape(text)}) Tj ET")

    # ------------------------------------------------------------ drawing primitives (PDF coordinates, y up)

    def text(self, x, y, text, font="regular", size=10, color=_INK, align="left", spacing=0.0):
        """One line of text; align "right" or "center" around x. spacing adds character spacing (points)."""
        w = text_width(text, font, size) + spacing * max(len(text) - 1, 0)
        if align == "right":
            x -= w
        elif align == "center":
            x -= w / 2
        tc = f"{spacing:g} Tc "  # character spacing is graphics state: always set it, or it leaks into later text
        self.pages[-1].append(f"BT {rgb(color)} rg {tc}/{FONTS[font]} {size:g} Tf {x:.2f} {y:.2f} Td ({_escape(text)}) Tj ET")
        return w

    @staticmethod
    def _rect_path(x, y, w, h, radius=0.0) -> str:
        r = max(0.0, min(radius, w / 2, h / 2))
        if not r:
            return f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re"
        k = r * 0.5523
        return (f"{x + r:.2f} {y:.2f} m {x + w - r:.2f} {y:.2f} l "
                f"{x + w - r + k:.2f} {y:.2f} {x + w:.2f} {y + r - k:.2f} {x + w:.2f} {y + r:.2f} c "
                f"{x + w:.2f} {y + h - r:.2f} l "
                f"{x + w:.2f} {y + h - r + k:.2f} {x + w - r + k:.2f} {y + h:.2f} {x + w - r:.2f} {y + h:.2f} c "
                f"{x + r:.2f} {y + h:.2f} l "
                f"{x + r - k:.2f} {y + h:.2f} {x:.2f} {y + h - r + k:.2f} {x:.2f} {y + h - r:.2f} c "
                f"{x:.2f} {y + r:.2f} l "
                f"{x:.2f} {y + r - k:.2f} {x + r - k:.2f} {y:.2f} {x + r:.2f} {y:.2f} c h")

    def rect(self, x, y, w, h, fill=None, stroke=None, radius=0.0, line_width=0.6):
        """A rectangle with its lower-left corner at (x, y); radius rounds the corners."""
        if w <= 0 or h <= 0 or not (fill or stroke):
            return
        self._paint(self._rect_path(x, y, w, h, radius), fill, stroke, line_width)

    def clip(self, x, y, w, h, radius=0.0):
        """Clip what follows to a (rounded) rectangle, until unclip()."""
        self.pages[-1].append("q " + self._rect_path(x, y, w, h, radius) + " W n")

    def unclip(self):
        self.pages[-1].append("Q")

    def circle(self, cx, cy, r, fill=None, stroke=None, line_width=0.6):
        k = r * 0.5523
        path = (f"{cx + r:.2f} {cy:.2f} m "
                f"{cx + r:.2f} {cy + k:.2f} {cx + k:.2f} {cy + r:.2f} {cx:.2f} {cy + r:.2f} c "
                f"{cx - k:.2f} {cy + r:.2f} {cx - r:.2f} {cy + k:.2f} {cx - r:.2f} {cy:.2f} c "
                f"{cx - r:.2f} {cy - k:.2f} {cx - k:.2f} {cy - r:.2f} {cx:.2f} {cy - r:.2f} c "
                f"{cx + k:.2f} {cy - r:.2f} {cx + r:.2f} {cy - k:.2f} {cx + r:.2f} {cy:.2f} c h")
        self._paint(path, fill, stroke, line_width)

    def polygon(self, points, fill=None, stroke=None, line_width=0.6):
        (x0, y0), rest = points[0], points[1:]
        path = f"{x0:.2f} {y0:.2f} m " + " ".join(f"{x:.2f} {y:.2f} l" for x, y in rest) + " h"
        self._paint(path, fill, stroke, line_width)

    def line(self, x1, y1, x2, y2, color=_MUTED, line_width=0.6, dash=None):
        d = f"[{' '.join(f'{v:g}' for v in dash)}] 0 d " if dash else ""
        self.pages[-1].append(f"q {d}{rgb(color)} RG {line_width:g} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q")

    def _paint(self, path, fill, stroke, line_width):
        ops = "q "
        if fill:
            ops += f"{rgb(fill)} rg "
        if stroke:
            ops += f"{rgb(stroke)} RG {line_width:g} w "
        ops += path + (" B" if fill and stroke else " f" if fill else " S") + " Q"
        self.pages[-1].append(ops)

    def space(self, h: float = 6):
        self.y -= h

    def heading(self, text: str, level: int = 1):
        size = {1: 18, 2: 13.5, 3: 11}.get(level, 11)
        lines = wrap(text, "bold", size, self.width)
        self._need(size * 1.4 * min(len(lines), 2) + (8 if level <= 2 else 4) + 24)
        self.space(8 if level == 1 else 10 if level == 2 else 6)
        for ln in lines:
            self._need(size * 1.35)
            self.y -= size * 1.15
            self._text(MARGIN, self.y, ln, "bold", size, _ACCENT if level == 2 else _INK)
            self.y -= size * 0.2
        if level <= 2:
            self.pages[-1].append(f"{_MUTED} RG 0.5 w {MARGIN:.2f} {self.y - 2:.2f} m {PAGE_W - MARGIN:.2f} {self.y - 2:.2f} l S")
            self.y -= 6
        else:
            self.y -= 2

    def paragraph(self, text: str, size: float = 10, font: str = "regular", color: str = _INK, indent: float = 0):
        lead = size * 1.4
        for ln in wrap(text, font, size, self.width - indent):
            self._need(lead)
            self.y -= lead
            self._text(MARGIN + indent, self.y + size * 0.3, ln, font, size, color)
        self.y -= 3

    def muted(self, text: str, size: float = 9):
        self.paragraph(text, size, "regular", _MUTED)

    def bullets(self, items, size: float = 10):
        lead = size * 1.4
        for item in items:
            lines = wrap(item, "regular", size, self.width - 14)
            for i, ln in enumerate(lines):
                self._need(lead)
                self.y -= lead
                if i == 0:
                    self._text(MARGIN + 2, self.y + size * 0.3, "-", "regular", size, _MUTED)
                self._text(MARGIN + 14, self.y + size * 0.3, ln, "regular", size)
        self.y -= 3

    def pairs(self, rows, size: float = 9.5):
        """Label: value rows, labels in bold, values wrapped beside them."""
        if not rows:
            return
        lw = min(max(text_width(str(k), "bold", size) for k, _ in rows) + 12, self.width * 0.35)
        lead = size * 1.4
        for k, v in rows:
            lines = wrap(str(v), "regular", size, self.width - lw) or [""]
            for i, ln in enumerate(lines):
                self._need(lead)
                self.y -= lead
                if i == 0:
                    self._text(MARGIN, self.y + size * 0.3, str(k), "bold", size, _MUTED)
                self._text(MARGIN + lw, self.y + size * 0.3, ln, "regular", size)
        self.y -= 3

    def code(self, text: str, size: float = 8):
        lead = size * 1.35
        lines = wrap(text, "mono", size, self.width - 12)
        i = 0
        while i < len(lines):
            self._need(lead + 8)
            room = int((self.y - (MARGIN + 18) - 8) // lead)
            chunk = lines[i:i + max(room, 1)]
            h = len(chunk) * lead + 8
            self.pages[-1].append(f"0.95 0.96 0.98 rg {MARGIN:.2f} {self.y - h:.2f} {self.width:.2f} {h:.2f} re f")
            self.y -= 4
            for ln in chunk:
                self.y -= lead
                self._text(MARGIN + 6, self.y + size * 0.3, ln, "mono", size)
            self.y -= 4
            i += len(chunk)
        self.y -= 4

    def build(self) -> bytes:
        objs = []  # object bodies; object n is objs[n-1]

        def add(body) -> int:
            objs.append(body)
            return len(objs)

        fonts = {
            "F1": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"),
            "F2": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"),
            "F3": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"),
            "F4": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>"),
            "F5": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>"),
        }
        pages_id = add(None)  # filled in below
        res = "<< /Font << " + " ".join(f"/{k} {v} 0 R" for k, v in fonts.items()) + " >> >>"
        kids = []
        total = len(self.pages)
        body = self.pages
        for n, ops in enumerate(body, 1):
            foot = []
            if self.decorate:  # drawing calls write to pages[-1]: point that at this page's decorations
                self.pages = [foot]
                try:
                    self.decorate(n, total)
                finally:
                    self.pages = body
            else:
                label = f"{self.footer}   " if self.footer else ""
                ft = f"{label}Page {n} of {total}"
                foot.append(f"BT {_MUTED} rg /F1 8 Tf {PAGE_W - MARGIN - text_width(ft, 'regular', 8):.2f} {MARGIN - 20:.2f} Td "
                            f"({_escape(ft)}) Tj ET")
            layers = foot + ops if self.decorate else ops + foot  # decorations go under the content
            stream = zlib.compress("\n".join(layers).encode("latin-1"))
            cid = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream")
            kids.append(add((f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {PAGE_W:g} {PAGE_H:g}] "
                             f"/Resources {res} /Contents {cid} 0 R >>").encode("latin-1")))
        objs[pages_id - 1] = (f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {total} >>").encode("latin-1")
        info = add(f"<< /Title ({_escape(self.title)}) /Producer (Artemis Threat Hunter) >>".encode("latin-1"))
        catalog = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("latin-1"))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        for off in offsets:
            out += b"%010d 00000 n \n" % off
        out += (b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                % (len(objs) + 1, catalog, info, xref))
        return bytes(out)
