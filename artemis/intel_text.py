"""Text helpers for the Intel feed and the News reader: HTML to plain reading blocks, RSS and Atom parsing, and
the readable part of a full article page. Standard library only.

Nothing from a feed or a web page is ever rendered as HTML: the reader gets plain text blocks
({"t": "h" | "p" | "li" | "pre" | "quote", "text": ...}) that the page shows with textContent, and the links found
in the article as a separate list of https URLs.

XML is parsed only after refusing any DOCTYPE or ENTITY declaration (no entity expansion), and every input is
size-capped by the caller.
"""
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser

MAX_BLOCKS = 600
MAX_BLOCK = 6000
MAX_ARTICLE = 200_000
_WS = re.compile(r"[ \t\r\f\v\u00a0]+")

_BLOCK = {"p", "div", "section", "article", "main", "li", "ul", "ol", "pre", "blockquote", "h1", "h2", "h3", "h4",
          "h5", "h6", "tr", "table", "figure", "figcaption", "dd", "dt", "dl", "header", "footer", "aside", "nav",
          "br", "hr"}
_SKIP = {"script", "style", "noscript", "svg", "iframe", "form", "button", "select", "textarea", "template",
         "object", "embed", "canvas", "video", "audio", "picture", "head", "title"}
_CHROME = {"nav", "footer", "header", "aside"}


def iso(dt: datetime | None) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_date(text: str) -> str:
    """An ISO-8601 UTC timestamp from an RSS (RFC 822) or Atom (ISO) date; "" when it can't be read."""
    text = (text or "").strip()
    if not text:
        return ""
    try:
        return iso(parsedate_to_datetime(text))
    except Exception:
        pass
    t = text.replace("Z", "+00:00")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", t):
        t += "T00:00:00+00:00"
    try:
        return iso(datetime.fromisoformat(t))
    except Exception:
        return ""


class _Blocks(HTMLParser):
    def __init__(self, base_url: str = ""):
        super().__init__(convert_charrefs=True)
        self.blocks: list[dict] = []
        self.links: list[str] = []
        self.base = base_url
        self._buf: list[str] = []
        self._kind = "p"
        self._skip = 0
        self._pre = 0
        self._stack: list[str] = []
        self.in_article = 0
        self.in_chrome = 0
        self._marks: list[tuple[bool, bool]] = []  # per block: (inside <article>/<main>, inside nav/footer/...)

    def _flush(self):
        text = "".join(self._buf)
        self._buf = []
        if self._pre:
            text = text.strip("\n")
        else:
            text = _WS.sub(" ", text).replace(" \n", "\n").replace("\n ", "\n").strip()
        if not text or len(self.blocks) >= MAX_BLOCKS:
            return
        self.blocks.append({"t": self._kind, "text": text[:MAX_BLOCK]})
        self._marks.append((self.in_article > 0, self.in_chrome > 0))

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self._skip += 1
            return
        if self._skip:
            return
        if tag in ("article", "main"):
            self.in_article += 1
        if tag in _CHROME:
            self.in_chrome += 1
        if tag == "br":
            self._buf.append("\n")
            return
        if tag == "a":
            href = dict(attrs).get("href") or ""
            url = _absolute(href, self.base)
            if url and url not in self.links and len(self.links) < 300:
                self.links.append(url)
            return
        if tag in _BLOCK:
            self._flush()
            if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
                self._kind = "h"
            elif tag == "li":
                self._kind = "li"
            elif tag == "pre":
                self._kind = "pre"
                self._pre += 1
            elif tag == "blockquote":
                self._kind = "quote"
            else:
                self._kind = "pre" if self._pre else "p"
            if tag != "br":
                self._stack.append(tag)

    def handle_endtag(self, tag):
        if tag in _SKIP:
            self._skip = max(0, self._skip - 1)
            return
        if self._skip:
            return
        if tag in _BLOCK and tag != "br":
            self._flush()
            if tag == "pre":
                self._pre = max(0, self._pre - 1)
            self._kind = "pre" if self._pre else "p"
        if tag in ("article", "main"):
            self.in_article = max(0, self.in_article - 1)
        if tag in _CHROME:
            self.in_chrome = max(0, self.in_chrome - 1)

    def handle_data(self, data):
        if not self._skip:
            self._buf.append(data)

    def close(self):
        super().close()
        self._flush()


def _absolute(href: str, base: str) -> str:
    href = (href or "").strip()
    if href.startswith("//"):
        href = "https:" + href
    elif href.startswith("/") and base:
        m = re.match(r"^(https://[^/]+)", base)
        href = (m.group(1) + href) if m else ""
    return href if re.match(r"^https://[^\s\"'<>]+$", href) else ""


def html_blocks(html: str, base_url: str = "") -> tuple[list[dict], list[str]]:
    """(reading blocks, https links) from an HTML fragment."""
    p = _Blocks(base_url)
    try:
        p.feed((html or "")[:MAX_ARTICLE * 5])
        p.close()
    except Exception:
        pass
    return p.blocks, p.links


def article_blocks(html: str, base_url: str = "") -> tuple[list[dict], list[str], str]:
    """(blocks, links, title) of the readable part of a full web page: the <article> (or <main>) when it holds
    the text, else every paragraph outside the page's navigation, header, footer and sidebars."""
    p = _Blocks(base_url)
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    if m:
        title = _WS.sub(" ", unescape(re.sub(r"<[^>]+>", "", m.group(1)))).strip()[:300]
    try:
        p.feed((html or "")[:MAX_ARTICLE * 10])
        p.close()
    except Exception:
        pass
    inside = [b for b, (art, chrome) in zip(p.blocks, p._marks) if art and not chrome]
    if sum(len(b["text"]) for b in inside) >= 400:
        blocks = inside
    else:
        blocks = [b for b, (art, chrome) in zip(p.blocks, p._marks) if not chrome]
        blocks = [b for b in blocks if b["t"] in ("h", "li", "pre", "quote") or len(b["text"]) >= 40]
    return trim_blocks(blocks), p.links, title


def trim_blocks(blocks: list[dict], limit: int = MAX_ARTICLE) -> list[dict]:
    out, total = [], 0
    for b in blocks:
        if total >= limit:
            break
        out.append(b)
        total += len(b["text"])
    return out


def blocks_text(blocks: list[dict]) -> str:
    return "\n".join(b["text"] for b in blocks or [])


def plain(html: str, limit: int = 1200) -> str:
    """One paragraph of plain text from an HTML fragment (a feed summary)."""
    blocks, _ = html_blocks(html)
    text = " ".join(b["text"] for b in blocks)
    text = _WS.sub(" ", text.replace("\n", " ")).strip()
    return text if len(text) <= limit else text[:limit - 1].rsplit(" ", 1)[0] + "…"


# ---------------------------------------------------------------------------------------------- RSS / Atom

class FeedError(ValueError):
    pass


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def _child(el, *names):
    for c in el:
        if _local(c.tag) in names:
            return c
    return None


def _children(el, name):
    return [c for c in el if _local(c.tag) == name]


def _text(el) -> str:
    if el is None:
        return ""
    return "".join(el.itertext()).strip()


def parse_feed(data: bytes | str) -> dict:
    """{"title", "items": [{guid, title, link, published, author, categories, summary_html, content_html}]} from
    RSS 2.0, RSS 1.0 (RDF) or Atom. Raises FeedError for anything else."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data or b"")
    head = raw[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in raw.lower():
        raise FeedError("the feed declares a DOCTYPE or entities; refused")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as e:
        raise FeedError(f"not a valid RSS or Atom feed ({e})") from None
    kind = _local(root.tag)
    items = []
    if kind == "rss" or kind == "rdf":
        chan = _child(root, "channel")
        title = _text(_child(chan, "title")) if chan is not None else ""
        nodes = _children(chan, "item") if chan is not None else []
        if kind == "rdf" or not nodes:
            nodes = nodes or _children(root, "item")
        for it in nodes:
            link = _text(_child(it, "link"))
            guid = _text(_child(it, "guid")) or link
            items.append({
                "guid": guid, "title": _text(_child(it, "title")), "link": link,
                "published": parse_date(_text(_child(it, "pubdate", "date", "published", "updated"))),
                "author": _text(_child(it, "creator", "author")),
                "categories": [_text(c) for c in _children(it, "category") if _text(c)][:20],
                "summary_html": _text(_child(it, "description", "summary")),
                "content_html": _text(_child(it, "encoded", "content")),
            })
    elif kind == "feed":
        title = _text(_child(root, "title"))
        for it in _children(root, "entry"):
            link = ""
            for ln in _children(it, "link"):
                if (ln.get("rel") or "alternate") == "alternate" and ln.get("href"):
                    link = ln.get("href")
                    break
            author = _child(it, "author")
            items.append({
                "guid": _text(_child(it, "id")) or link, "title": _text(_child(it, "title")), "link": link,
                "published": parse_date(_text(_child(it, "published", "updated"))),
                "author": _text(_child(author, "name")) if author is not None else "",
                "categories": [c.get("term") for c in _children(it, "category") if c.get("term")][:20],
                "summary_html": _text(_child(it, "summary")),
                "content_html": _text(_child(it, "content")),
            })
    else:
        raise FeedError("not an RSS or Atom feed")
    return {"title": title, "items": items}
