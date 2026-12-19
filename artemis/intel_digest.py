"""The intel digest: the top of the Intel feed, by priority, as Markdown or a dark PDF in the app's palette."""
from datetime import datetime, timezone

from artemis.pdfwriter import MARGIN, PAGE_H, PAGE_W, PdfDoc, wrap
from artemis.report_pdf import ACCENT_TEXT, BAND, BODY, CYAN, FAINT, INDIGO, INK, LINE, MUTED, PAGE_BG, _fit

KIND = {"cve": "CVE", "campaign": "Campaign", "news": "News"}
L, W = MARGIN, PAGE_W - 2 * MARGIN
RED, AMBER, GREEN = "#f87171", "#f5b544", "#34d399"


def _when() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _facts(it: dict) -> list[str]:
    out = []
    if it.get("kev"):
        out.append(f"CISA KEV since {it['kev'].get('date_added')}" +
                   (" (ransomware)" if str(it["kev"].get("ransomware", "")).lower() == "known" else ""))
    if it.get("epss"):
        out.append(f"EPSS {it['epss']['score'] * 100:.1f}%")
    if (it.get("cvss") or {}).get("score") is not None:
        out.append(f"CVSS {it['cvss']['score']:g}")
    if it.get("rules"):
        out.append(f"{len(it['rules'])} Sigma rule(s)")
    if it.get("ioc_count"):
        out.append(f"{it['ioc_count']} IOCs")
    return out


def markdown(items: list[dict], platform: str, total: int) -> str:
    out = [f"# Intel digest, {_when()[:10]}", "",
           f"The {len(items)} highest-priority items of {total} in the Intel feed" +
           (f", with queries for {platform}" if platform else "") + ".", ""]
    for i, it in enumerate(items, 1):
        out += [f"## {i}. {it.get('title') or it['id']}", "",
                f"{KIND.get(it['kind'], it['kind'])} · {it.get('source_label') or ''} · "
                f"{(it.get('published') or '')[:10]} · priority {it.get('score', 0)}/100", ""]
        if _facts(it):
            out += ["**" + " · ".join(_facts(it)) + "**", ""]
        if it.get("reasons"):
            out += ["Why it matters: " + "; ".join(it["reasons"]), ""]
        if it.get("summary"):
            out += [it["summary"], ""]
        if it.get("techniques"):
            out += ["Techniques: " + ", ".join(f"{t['id']} {t.get('name', '')} ({t.get('how_label', t['how'])})"
                                              for t in it["techniques"][:12]), ""]
        if it.get("actors"):
            out += ["Threat actors: " + ", ".join(a["name"] for a in it["actors"]), ""]
        if it.get("url"):
            out += [f"Source: {it['url']}", ""]
    out += ["", "Build a hunt plan for any item in Artemis: Intel tab > Build hunt plan."]
    return "\n".join(out)


class _Digest:
    def __init__(self, items, platform, total):
        self.items, self.platform, self.total = items, platform, total
        self.doc = PdfDoc(title="Artemis intel digest", footer="Artemis intel digest",
                          page_top=lambda n: PAGE_H - (150 if n == 1 else 70), decorate=self._decorate)

    def _decorate(self, n, total):
        d = self.doc
        d.rect(0, 0, PAGE_W, PAGE_H, fill=PAGE_BG)
        if n == 1:
            d.rect(0, PAGE_H - 120, PAGE_W, 120, fill=BAND)
            d.rect(0, PAGE_H - 122, PAGE_W, 2, fill=INDIGO)
            d.text(L, PAGE_H - 52, "ARTEMIS  ·  INTEL DIGEST", "bold", 8, CYAN, spacing=1.4)
            d.text(L, PAGE_H - 82, f"Threat intel digest, {_when()[:10]}", "bold", 20, INK)
            sub = f"Top {len(self.items)} of {self.total} items by priority" + (f"  ·  queries for {self.platform}" if self.platform else "")
            d.text(L, PAGE_H - 102, _fit(sub, "regular", 9.5, W), "regular", 9.5, BODY)
        else:
            d.rect(0, PAGE_H - 30, PAGE_W, 30, fill=BAND)
            d.text(L, PAGE_H - 19, "ARTEMIS  ·  INTEL DIGEST", "bold", 7.5, CYAN, spacing=1.4)
        d.line(L, MARGIN - 6, L + W, MARGIN - 6, LINE, 0.6)
        d.text(L, MARGIN - 18.5, f"Artemis Threat Hunter  ·  Intel digest  ·  Generated {_when()}", "regular", 7.2, MUTED)
        d.text(L + W, MARGIN - 18.5, f"Page {n} of {total}", "bold", 7.2, INK, align="right")

    def _lines(self, text, font, size, color, indent=0, lead=1.4):
        d = self.doc
        for ln in wrap(text, font, size, W - indent):
            d.need(size * lead)
            d.y -= size * lead
            d.text(L + indent, d.y + size * 0.3, ln, font, size, color)

    def item(self, i, it):
        d = self.doc
        title_lines = wrap(f"{i}. {it.get('title') or it['id']}", "bold", 12, W - 60)
        d.need(16 * len(title_lines) + 60)
        d.y -= 10
        sc = it.get("score", 0)
        col = RED if sc >= 70 else AMBER if sc >= 45 else GREEN
        top = d.y
        d.rect(L + W - 44, top - 18, 44, 18, fill=col, radius=9)
        d.text(L + W - 22, top - 12.5, f"{sc}", "bold", 9, PAGE_BG, align="center")
        for ln in title_lines:
            d.y -= 15
            d.text(L, d.y, ln, "bold", 12, INK)
        meta = " · ".join(x for x in (KIND.get(it["kind"], it["kind"]), it.get("source_label") or "",
                                      (it.get("published") or "")[:10]) if x)
        self._lines(meta, "regular", 8.5, FAINT)
        if _facts(it):
            self._lines(" · ".join(_facts(it)), "bold", 9, ACCENT_TEXT)
        if it.get("reasons"):
            self._lines("Why: " + "; ".join(it["reasons"][:4]), "regular", 9, BODY)
        if it.get("summary"):
            s = it["summary"]
            self._lines(s if len(s) < 700 else s[:700].rsplit(" ", 1)[0] + "...", "regular", 9, BODY)
        if it.get("techniques"):
            self._lines("Techniques: " + ", ".join(f"{t['id']} {t.get('name', '')}" for t in it["techniques"][:10]),
                        "regular", 8.5, MUTED)
        if it.get("url"):
            self._lines(it["url"], "mono", 7.5, FAINT)
        d.y -= 6
        d.need(4)
        d.line(L, d.y, L + W, d.y, LINE, 0.5)

    def render(self) -> bytes:
        if not self.items:
            self._lines("The feed is empty: refresh it in the Intel tab first.", "regular", 10, BODY)
        for i, it in enumerate(self.items, 1):
            self.item(i, it)
        return self.doc.build()


def pdf(items: list[dict], platform: str, total: int) -> bytes:
    return _Digest(items, platform, total).render()
