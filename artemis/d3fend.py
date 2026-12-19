"""MITRE D3FEND countermeasures for ATT&CK techniques: what to put in place where a detection gap is.

content/d3fend_map.json is built from the D3FEND ontology (d3fend-protege.ttl, MIT licence, see NOTICE) with
`python -m artemis --build-d3fend-index TTL OUT_JSON`. The mapping is inferred the way D3FEND does it: an
offensive technique and a defensive technique are linked when they act on the same digital artifact (a
process, a file, a network traffic flow, an authentication service ...), or when the defence acts on a parent
of the artifact the attack uses (Process Spawn Analysis covers Create Process). Sub-techniques inherit the
artifacts of their parent technique. Very generic artifacts (Digital Artifact, Resource ...) are not used for
matching, so each technique gets the countermeasures that are specific to it."""
import json
import re
from pathlib import Path

TACTICS = ["Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"]
TACTIC_HINT = {"Model": "know what you have", "Harden": "make the technique harder to use",
               "Detect": "see it when it happens", "Isolate": "contain it", "Deceive": "lure and expose it",
               "Evict": "remove the attacker", "Restore": "recover"}
_GENERIC = {"DigitalArtifact", "Artifact", "Resource", "DigitalInformationBearer", "DigitalInformation",
            "PhysicalArtifact", "DigitalEvent", "Thing", "Information", "Software", "Storage", "Object",
            "DigitalObject", "ComputingResource"}
URL = "https://d3fend.mitre.org/technique/d3f:{name}/"

_BLOCK = re.compile(r"^:([A-Za-z0-9_.\-]+) a ([^\n]*?)(?:\n(?:    |\t).*?)*?\s\.\s*$", re.M | re.S)


def _parse(ttl: str) -> dict:
    out = {}
    for blk in re.split(r"\n(?=:[A-Za-z0-9_.\-]+ a )", ttl):
        m = re.match(r":([A-Za-z0-9_.\-]+) a ", blk)
        if not m:
            continue
        name = m.group(1)
        lab = re.search(r'rdfs:label "([^"]+)"', blk)
        aid = re.search(r':attack-id "([^"]+)"', blk)
        did = re.search(r':d3fend-id "([^"]+)"', blk)
        dfn = re.search(r':definition "((?:[^"\\]|\\.)*)"', blk)
        sub = re.search(r"rdfs:subClassOf (.*?)(?:;\n    (?=\S)|\s\.\s*$)", blk, re.S)
        parents, restr = [], []
        if sub:
            body = sub.group(1)
            for r in re.finditer(r"owl:onProperty :([A-Za-z0-9_\-]+)\s*;\s*owl:someValuesFrom :([A-Za-z0-9_.\-]+)", body):
                restr.append((r.group(1), r.group(2)))
            stripped = re.sub(r"\[[^\]]*\]", "", body)
            parents = [x for x in re.findall(r":([A-Za-z0-9_.\-]+)", stripped) if x != "Restriction"]
        en = re.search(r":enables :([A-Za-z]+)", blk)
        restr = [(pp, a) for pp, a in restr if pp != "enables"]
        out[name] = {"label": lab.group(1) if lab else name, "attack": aid.group(1) if aid else "",
                     "d3": did.group(1) if did else "", "def": dfn.group(1).replace('\\"', '"') if dfn else "",
                     "parents": parents, "restr": restr, "enables": en.group(1) if en else ""}
    return out


def build_index(ttl: str) -> dict:
    """{"version", "techniques": {T-id: [d3fend ids]}, "countermeasures": {d3fend id: {...}}}"""
    g = _parse(ttl)

    def ancestors(n, depth=3):
        seen, frontier = [], [n]
        for _ in range(depth):
            nxt = []
            for x in frontier:
                for p in (g.get(x) or {}).get("parents") or []:
                    if p not in seen and p != n:
                        seen.append(p)
                        nxt.append(p)
            frontier = nxt
        return seen

    def tactic(n):
        for x in [n] + ancestors(n, 8):
            e = (g.get(x) or {}).get("enables")
            if e in TACTICS:
                return e
        return ""

    children = {}
    for n, v in g.items():
        for p in v["parents"]:
            children.setdefault(p, set()).add(n)

    def artifacts(n, offensive):
        v = g[n]
        arts = {a for _p, a in v["restr"] if a in g and not g[a]["attack"] and not g[a]["d3"] and a not in _GENERIC}
        if offensive:   # sub-techniques inherit their parent's artifacts
            for p in v["parents"]:
                if p in g and g[p]["attack"]:
                    arts |= artifacts(p, True)
        return arts

    defs = {n: artifacts(n, False) for n, v in g.items() if v["d3"] and v["restr"]}
    by_art = {}
    for n, arts in defs.items():
        for a in arts:
            by_art.setdefault(a, set()).add(n)
    techniques, used = {}, set()
    for n, v in g.items():
        if not v["attack"] or not re.fullmatch(r"T\d{4}(\.\d{3})?", v["attack"]):
            continue
        score = {}
        for a in artifacts(n, True):
            for h in by_art.get(a, set()):
                score[h] = max(score.get(h, 0), 2)          # the defence acts on the very artifact
            for x in [p for p in ancestors(a, 2) if p not in _GENERIC] + list(children.get(a, set())):
                for h in by_art.get(x, set()):
                    score[h] = max(score.get(h, 0), 1)      # ... or on its parent or child artifact
        score = {h: v for h, v in score.items() if tactic(h)}
        if score:
            ranked = sorted(score, key=lambda h: (-score[h], TACTICS.index(tactic(h)), g[h]["label"]))
            techniques[v["attack"]] = [g[h]["d3"].strip() for h in ranked][:40]
            used |= set(score)
    for tid in list(techniques):   # a parent technique without artifacts of its own: its sub-techniques' defences
        base = tid.split(".")[0]
        if "." in tid and base not in techniques:
            techniques[base] = []
    for base in [t for t in techniques if "." not in t]:
        if not techniques[base] or all(x for x in []):
            merged = []
            for tid, ids in sorted(techniques.items()):
                if tid.startswith(base + "."):
                    merged += [x for x in ids if x not in merged]
            techniques[base] = techniques[base] or merged[:40]
    cms = {}
    for h in used:
        v = g[h]
        cms[v["d3"].strip()] = {"id": v["d3"].strip(), "name": v["label"], "tactic": tactic(h), "url": URL.format(name=h),
                        "definition": re.sub(r"\s+", " ", v["def"])[:400]}
    ver = re.search(r'owl:versionInfo "([^"]+)"', ttl)
    return {"version": ver.group(1) if ver else "", "built": __import__("datetime").date.today().isoformat(), "source": "MITRE D3FEND ontology (MIT)",
            "techniques": dict(sorted(techniques.items())), "countermeasures": dict(sorted(cms.items()))}


_cache = {}


def load(content_dir) -> dict:
    p = Path(content_dir) / "d3fend_map.json"
    key = str(p)
    if key not in _cache:
        _cache[key] = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {"techniques": {}, "countermeasures": {}}
    return _cache[key]


def for_technique(idx: dict, tid: str, limit: int = 12) -> list[dict]:
    """Countermeasures for a technique (a sub-technique falls back to its parent), the most specific first."""
    ids = idx["techniques"].get(tid) or idx["techniques"].get(tid.split(".")[0]) or []
    return [idx["countermeasures"][d] for d in ids if d in idx["countermeasures"]][:limit]


def for_gaps(idx: dict, gaps: list[dict], limit: int = 6) -> list[dict]:
    """[{technique, name, countermeasures}] for gap techniques ({id, name})."""
    return [{"id": g["id"], "name": g.get("name") or g["id"], "countermeasures": for_technique(idx, g["id"], limit)}
            for g in gaps]
