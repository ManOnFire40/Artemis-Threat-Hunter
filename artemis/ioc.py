"""IOC hunting: paste hashes, IP addresses, domains and URLs, get hunting queries for any target.

Indicators are pulled out of free text (a report, a CSV column, a defanged list such as hxxp://evil[.]com),
de-duplicated and grouped by kind. Each kind becomes one or two detections on Artemis' own vocabulary, so the
shared compiler renders them for every target, Connect SIEM environments included:

  md5 / sha1 / sha256  process_start (the started image) and file_change (the written file) on hash.<kind>
  ip                   network on net.remote_ip
  domain               dns on dns.query and network on net.remote_host (the domain and its subdomains)
  url                  network on net.url (contains)

A list that is too long for a target (KATA 7.x allows 25 conditions) is split into several queries."""
import ipaddress
import re
from dataclasses import dataclass, field

from artemis.compiler import compile_card
from artemis.detection_ast import Cond, Or
from artemis.library import Detection

MAX_IOCS = 5000
KINDS = ("sha256", "sha1", "md5", "ip", "domain", "url")
KIND_LABELS = {"sha256": "SHA256", "sha1": "SHA1", "md5": "MD5", "ip": "IP address", "domain": "domain",
               "url": "URL"}

_HEX = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_URL_RE = re.compile(r"^(?:https?|ftp)://[^\s/$.?#][^\s]*$", re.I)
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$", re.I)
# Words that look like domains but are file names or code: never hunted as domains.
_FILE_SUFFIXES = {"exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "lnk", "scr", "msi",
                  "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "dat", "tmp", "zip", "rar",
                  "7z", "gz", "tar", "iso", "img", "vhd", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt",
                  "pptx", "pdf", "rtf", "png", "jpg", "jpeg", "gif", "py", "sh", "jar", "class", "elf", "bin"}
_SPLIT = re.compile(r"[\s,;|\"'<>()\[\]{}]+")


def refang(text: str) -> str:
    """Undo the usual defanging: hxxp, [.] (.) {.} [dot], [:], [at], and a trailing [/]"""
    t = re.sub(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", ".", text, flags=re.I)
    t = re.sub(r"\[\s*:\s*\]", ":", t)
    t = re.sub(r"\[\s*(?:@|at)\s*\]", "@", t, flags=re.I)
    t = re.sub(r"\[/\]", "/", t)
    t = re.sub(r"\bh(?:xx|\*\*|XX)p(s?)\b", r"http\1", t)
    t = re.sub(r"\bfxp\b", "ftp", t, flags=re.I)
    return t


def classify(token: str) -> tuple[str | None, str]:
    """(kind, normalized value) for one token; kind None when it is no indicator Artemis can hunt."""
    tok = token.strip().strip(".")
    if not tok:
        return None, tok
    if _HEX_RE.match(tok) and len(tok) in _HEX:
        return _HEX[len(tok)], tok.lower()
    try:
        ip = ipaddress.ip_address(tok)
        return "ip", str(ip)
    except ValueError:
        pass
    if _URL_RE.match(tok):
        return "url", tok
    low = tok.lower()
    if _DOMAIN_RE.match(low):
        if low.rsplit(".", 1)[1] in _FILE_SUFFIXES:
            return None, tok
        return "domain", low
    return None, tok


@dataclass
class IocSet:
    values: dict[str, list[str]] = field(default_factory=lambda: {k: [] for k in KINDS})
    ignored: list[str] = field(default_factory=list)
    truncated: bool = False

    def count(self) -> int:
        return sum(len(v) for v in self.values.values())

    def to_dict(self) -> dict:
        return {"values": self.values, "ignored": self.ignored[:200], "ignored_count": len(self.ignored),
                "truncated": self.truncated, "count": self.count()}


def parse_iocs(text: str) -> IocSet:
    """Every indicator in `text`, once, in the order first seen. Tokens that are no indicator are reported back
    (at most a few hundred are kept). A URL's host is hunted as a domain (or IP) too."""
    out = IocSet()
    seen: set[tuple[str, str]] = set()
    if not isinstance(text, str):
        return out

    def add(kind, value):
        if (kind, value) in seen:
            return
        if out.count() >= MAX_IOCS:
            out.truncated = True
            return
        seen.add((kind, value))
        out.values[kind].append(value)

    for raw in _SPLIT.split(refang(text)):
        if not raw:
            continue
        kind, value = classify(raw)
        if kind is None:
            if len(raw.strip(".:")) > 2 and raw not in out.ignored:
                out.ignored.append(raw)
            continue
        add(kind, value)
        if kind == "url":
            host = re.sub(r"^[a-z]+://", "", value, flags=re.I).split("/")[0].split("?")[0].split("#")[0]
            host = host.rsplit("@", 1)[-1]
            if host.startswith("[") and "]" in host:
                host = host[1:host.index("]")]
            elif host.count(":") == 1:
                host = host.split(":")[0]
            hk, hv = classify(host)
            if hk in ("domain", "ip"):
                add(hk, hv)
    return out


def _any(field_name: str, op: str, values: list[str]):
    conds = [Cond(field_name, op, v) for v in values]
    return conds[0] if len(conds) == 1 else Or(tuple(conds))


def _domain_any(field_name: str, domains: list[str]):
    conds = []
    for d in domains:
        conds.append(Cond(field_name, "eq", d))
        conds.append(Cond(field_name, "endswith", "." + d))
    return conds[0] if len(conds) == 1 else Or(tuple(conds))


@dataclass
class IocHunt:
    kind: str
    event: str
    title: str
    description: str
    builder: object  # (values) -> AST


def hunts_for(kind: str) -> list[IocHunt]:
    if kind in ("md5", "sha1", "sha256"):
        label = KIND_LABELS[kind]
        f = f"hash.{kind}"
        return [
            IocHunt(kind, "process_start", f"Processes started from a file with a listed {label}",
                    f"Process starts whose image {label} is one of the pasted hashes.",
                    lambda vs, f=f: _any(f, "eq", vs)),
            IocHunt(kind, "file_change", f"Files written with a listed {label}",
                    f"File creations or changes whose {label} is one of the pasted hashes.",
                    lambda vs, f=f: _any(f, "eq", vs))]
    if kind == "ip":
        return [IocHunt(kind, "network", "Connections to listed IP addresses",
                        "Network connections whose remote address is one of the pasted IP addresses.",
                        lambda vs: _any("net.remote_ip", "eq", vs))]
    if kind == "domain":
        return [IocHunt(kind, "dns", "DNS lookups of listed domains",
                        "DNS queries for one of the pasted domains or any of their subdomains.",
                        lambda vs: _domain_any("dns.query", vs)),
                IocHunt(kind, "network", "Connections to listed domains",
                        "Network connections whose remote host name is one of the pasted domains or a subdomain.",
                        lambda vs: _domain_any("net.remote_host", vs))]
    if kind == "url":
        return [IocHunt(kind, "network", "Requests to listed URLs",
                        "Network events whose URL contains one of the pasted URLs.",
                        lambda vs: _any("net.url", "contains", vs))]
    raise ValueError(f"unknown IOC kind {kind!r}")


def _chunks(values: list[str], size: int) -> list[list[str]]:
    return [values[i:i + size] for i in range(0, len(values), size)]


def _compile(hunt: IocHunt, values: list[str], version, tech_id: str):
    """Render `values` in as few queries as the target allows: split in halves while the target refuses a
    query for its size (a condition limit), never for anything else."""
    det = Detection(title=hunt.title, description=hunt.description, false_positives="", event=hunt.event,
                    ast=hunt.builder(values), source="ioc")
    card = compile_card(det, tech_id, version)
    reason = card.unavailable_reason or ""
    if card.query is None and len(values) > 1 and "conditions" in reason:
        half = (len(values) + 1) // 2
        return _compile(hunt, values[:half], version, tech_id) + _compile(hunt, values[half:], version, tech_id)
    return [(card, values)]


def ioc_cards(iocs: IocSet, version, batch: int = 200) -> list[dict]:
    """One card per detection and batch of indicators, in the order sha256, sha1, md5, ip, domain, url."""
    out = []
    for kind in KINDS:
        values = iocs.values.get(kind) or []
        if not values:
            continue
        for hunt in hunts_for(kind):
            parts = []
            for chunk in _chunks(values, batch):
                parts += _compile(hunt, chunk, version, "IOC")
            for i, (card, vals) in enumerate(parts):
                d = card.to_dict()
                d.update({"source": "ioc", "ioc_kind": kind, "ioc_count": len(vals), "event": hunt.event,
                          "technique_id": None})
                if len(parts) > 1:
                    d["title"] = f"{hunt.title} ({i + 1} of {len(parts)})"
                out.append(d)
    return out


def coverage(iocs: IocSet, versions) -> dict[str, dict]:
    """Per target: how many of the IOC detections render ({"ok": n, "total": m})."""
    out = {}
    for v in versions:
        cards = ioc_cards(iocs, v) if v.supported else []
        out[v.id] = {"ok": sum(1 for c in cards if c["query"]), "total": len(cards)}
    return out
