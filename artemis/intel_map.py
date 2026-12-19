"""From an intel item (a CVE, a campaign, a news article) to ATT&CK techniques, Sigma rules and IOCs.

Every technique carries how it was found, so the analyst can judge it:
  rule       a Sigma rule tagged with the CVE (cve.YYYY-NNNN) or naming it, e.g. SigmaHQ rules-emerging-threats
  listed     the source lists the technique (ATT&CK campaign, OTX pulse, MISP tag, Group-IB report)
  named      the text names the technique id (T1059.001)
  keyword    a phrase in the text (content/intel_map.yaml: keywords)
  actor      a technique of a threat actor the text names
  inferred   from the CVE's weakness (CWE) and the kind of product
  follow-on  what attackers usually do next after this kind of exploit
"""
import ipaddress
import re
from functools import lru_cache
from pathlib import Path

import yaml

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)
TECH_RE = re.compile(r"(?<![A-Za-z0-9])(T\d{4}(?:\.\d{3})?)(?![0-9])")
HOW_LABELS = {"rule": "Sigma rule for this CVE", "listed": "listed by the source", "named": "named in the text",
              "keyword": "keyword in the text", "actor": "used by a named threat actor",
              "inferred": "inferred from the weakness and product", "follow-on": "usual next step after this exploit"}
HOW_RANK = {"rule": 0, "listed": 1, "named": 2, "inferred": 3, "keyword": 4, "actor": 5, "follow-on": 6}
MAX_TECHNIQUES = 40


@lru_cache(maxsize=4)
def load_map(content_dir: str) -> dict:
    try:
        data = yaml.safe_load((Path(content_dir) / "intel_map.yaml").read_text(encoding="utf-8")) or {}
    except Exception:
        data = {}
    data.setdefault("classes", {})
    data.setdefault("cwe", {})
    data.setdefault("by_class", {})
    data.setdefault("cve_words", {})
    data.setdefault("keywords", {})
    data.setdefault("alias_stoplist", [])
    data.setdefault("rss", [])
    data["_dir"] = str(content_dir)
    data["_class_re"] = {k: _words_re(v.get("words") or []) for k, v in data["classes"].items()}
    data["_kw"] = [(_words_re([k]), k, list(v or [])) for k, v in (data["keywords"] or {}).items()]
    data["_cvew"] = [(_words_re([k]), k, list(v or [])) for k, v in (data["cve_words"] or {}).items()]
    return data


def _words_re(words: list[str]):
    words = [w for w in (str(x).strip().lower() for x in words) if w]
    if not words:
        return None
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)) +
                      r")(?![a-z0-9])")


def cves_in(text: str) -> list[str]:
    out = []
    for m in CVE_RE.finditer(text or ""):
        c = f"CVE-{m.group(1)}-{m.group(2)}"
        if c not in out:
            out.append(c)
    return out


def techniques_named(text: str) -> list[str]:
    out = []
    for m in TECH_RE.finditer(text or ""):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def _add(out: list[dict], tid: str, how: str, why: str) -> None:
    tid = tid.upper()
    for t in out:
        if t["id"] == tid:
            if HOW_RANK.get(how, 9) < HOW_RANK.get(t["how"], 9):
                t["how"], t["why"] = how, why
            return
    if len(out) < MAX_TECHNIQUES:
        out.append({"id": tid, "how": how, "why": why})


def sort_techniques(techs: list[dict]) -> list[dict]:
    return sorted(techs, key=lambda t: (HOW_RANK.get(t.get("how"), 9), t["id"]))


def product_classes(m: dict, text: str) -> list[str]:
    low = (text or "").lower()
    return [k for k, rx in m["_class_re"].items() if rx is not None and rx.search(low)]


def cve_techniques(m: dict, rec: dict) -> tuple[list[dict], list[str]]:
    """(techniques, product classes) for a CVE record {vendor, product, products, summary, title, cwes}."""
    prod = " ".join([rec.get("vendor") or "", rec.get("product") or ""] +
                    [" ".join(p) for p in rec.get("products") or []])
    text = " ".join([prod, rec.get("title") or "", rec.get("summary") or ""])
    classes = product_classes(m, prod) or product_classes(m, text)
    low = text.lower()
    out: list[dict] = []
    cwes = [c.upper() for c in rec.get("cwes") or []]
    for c in cwes:
        for t in m["cwe"].get(c) or []:
            _add(out, t, "inferred", f"weakness {c}")
        for name, spec in (m["by_class"] or {}).items():
            if c in [x.upper() for x in spec.get("cwes") or []]:
                picks = [t for k in classes for t in spec.get(k) or []] or list(spec.get("default") or [])
                for t in picks:
                    _add(out, t, "inferred", f"{c} ({name}) in {', '.join(classes) or 'an application'}")
    for rx, word, techs in m["_cvew"]:
        if rx.search(low):
            for t in techs:
                _add(out, t, "inferred", f"the description mentions “{word}”")
    for k in classes:
        spec = m["classes"].get(k) or {}
        for t in spec.get("techniques") or []:
            _add(out, t, "inferred", spec.get("label") or k)
    if out:
        follow = list(classes)
        implied = {"T1190": "edge", "T1203": "client", "T1068": "local", "T1210": "remote"}
        for t in out:
            k = implied.get(t["id"])
            if k and k not in follow:
                follow.append(k)
        for k in follow:
            spec = m["classes"].get(k) or {}
            for t in spec.get("follow_on") or []:
                _add(out, t, "follow-on", f"after exploiting a {str(spec.get('label') or k).lower()}")
    return sort_techniques(out), classes


class ActorMatcher:
    """Finds threat actor names and aliases in text. Short or common-word aliases are left out."""

    def __init__(self, profiles: list[dict], stoplist: list[str] | None = None):
        stop = {s.lower() for s in stoplist or []}
        self.by_name: dict[str, dict] = {}
        names = []
        for p in profiles or []:
            for n in [p.get("name")] + list(p.get("aliases") or []):
                n = (n or "").strip()
                key = n.lower()
                if len(n) < 4 or key in stop or key in self.by_name or not re.search(r"[A-Za-z]", n):
                    continue
                self.by_name[key] = p
                names.append(n)
        names.sort(key=len, reverse=True)
        self.rx = re.compile(r"(?<![A-Za-z0-9])(" + "|".join(re.escape(n) for n in names) + r")(?![A-Za-z0-9])",
                             re.I) if names else None

    def find(self, text: str) -> list[dict]:
        out, seen = [], set()
        if not self.rx or not text:
            return out
        for mt in self.rx.finditer(text):
            p = self.by_name.get(mt.group(1).lower())
            if p and p["id"] not in seen:
                seen.add(p["id"])
                out.append({"id": p["id"], "name": p["name"], "matched": mt.group(1),
                            "techniques": list(p.get("techniques") or []), "targets": str(p.get("targets") or "")})
        return out


def text_techniques(m: dict, text: str, actors: list[dict] | None = None, listed: list[str] | None = None) -> list[dict]:
    out: list[dict] = []
    for t in listed or []:
        _add(out, t, "listed", "listed by the source")
    for t in techniques_named(text):
        _add(out, t, "named", "named in the text")
    low = (text or "").lower()
    for rx, word, techs in m["_kw"]:
        if rx is not None and rx.search(low):
            for t in techs:
                _add(out, t, "keyword", f"mentions “{word}”")
    for a in actors or []:
        for t in (a.get("techniques") or [])[:15]:
            _add(out, t, "actor", f"used by {a['name']}")
    return sort_techniques(out)


# ---------------------------------------------------------------------------------------------- IOCs in news

_HASH = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_DEFANGED = re.compile(r"\b((?:hxxps?|fxp)\[?:\]?//[^\s<>\"']+|[A-Za-z0-9-]+(?:\[\.\]|\(\.\)|\{\.\})[A-Za-z0-9.\[\]()-]+)")
_IPV4 = re.compile(r"(?<![\d.])((?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3})(?!\d|\.\d)")


def news_iocs(text: str) -> str:
    """Indicators an article clearly gives as indicators: hashes, defanged domains and URLs, public IP addresses.
    Plain domains in running text are not taken (they are mostly vendor and news sites). Returns text for
    ioc.parse_iocs, one per line."""
    found = []
    for mt in _HASH.finditer(text or ""):
        found.append(mt.group(1))
    for mt in _DEFANGED.finditer(text or ""):
        found.append(mt.group(1))
    for mt in _IPV4.finditer(text or ""):
        ip = mt.group(1).replace("[.]", ".")
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_global:
            found.append(ip)
    seen, out = set(), []
    for f in found:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return "\n".join(out[:2000])


# ---------------------------------------------------------------------------------------------- Sigma rules

def sigma_cve_index(sigma_list: list[dict]) -> dict[str, list[dict]]:
    """{CVE id: [Sigma rule dict]} for rules tagged cve.YYYY-NNNN or naming the CVE in their title."""
    out: dict[str, list[dict]] = {}
    for r in sigma_list or []:
        cves = []
        for tag in r.get("tags") or []:
            mt = re.fullmatch(r"cve\.(\d{4})[-.](\d{4,7})", str(tag).strip().lower())
            if mt:
                cves.append(f"CVE-{mt.group(1)}-{mt.group(2)}")
        cves += cves_in(r.get("title") or "")
        for c in dict.fromkeys(cves):
            out.setdefault(c, []).append(r)
    return out


def rule_cards(cards_by_tech: dict[str, list[dict]], rule_ids: set[str]) -> list[tuple[str, dict]]:
    """(technique id, card) for the platform's cards compiled from these Sigma rule ids, once per rule."""
    out, seen = [], set()
    for tid in sorted(cards_by_tech):
        for c in cards_by_tech[tid]:
            rid = c.get("rule_id")
            if rid in rule_ids and rid not in seen and c.get("query"):
                seen.add(rid)
                out.append((tid, c))
    return out
