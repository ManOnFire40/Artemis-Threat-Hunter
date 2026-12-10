"""Group-IB Threat Intelligence (TI): pull threat actor profiles and their ATT&CK techniques, read-only.

The TI API (https://tap.group-ib.com/api/v2/) authenticates with the portal user name (e-mail) and an API key
(Profile > Security and Access > Personal token), sent as HTTP Basic auth. Actors are in the collections
apt/threat_actor (nation-state) and hi/threat_actor (financially motivated, "human intelligence"); their TTPs come
from the threat reports in apt/threat and hi/threat (each report's mitreMatrix names the attack patterns and the
report's threatActor links it to an actor). Collections are read with the /updated feed, page by page (seqUpdate).

The parser is tolerant: field names that differ between API versions are looked up in several places, and
technique ids are read from any mitre / attack-pattern field, so an API change loses detail instead of failing.
Exports saved from the portal or from the API (JSON) are read by the same parser (parse_export).

Security: https only; the API key is kept in memory in the connection's request headers for this session and is
never written to disk, logged or returned; nothing is ever sent to Group-IB except the read requests.
"""
import base64
import json
import re

from artemis.siem.http import Client, ConnectError

DEFAULT_URL = "https://tap.group-ib.com/api/v2"
KINDS = {"apt": "Nation-state (APT)", "hi": "Financially motivated"}
PAGE = 100
MAX_PAGES = 40
TECH = re.compile(r"T\d{4}(?:\.\d{3})?")
_TTP_KEY = re.compile(r"mitre|attack_?pattern|technique|ttp", re.I)


def _txt(v) -> str:
    """Text from a value that may be a string, {"en": "..."} or a list of either."""
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, dict):
        for k in ("en", "name", "value", "title"):
            if isinstance(v.get(k), str):
                return v[k].strip()
        return ""
    if isinstance(v, list):
        return ", ".join(t for t in (_txt(x) for x in v) if t)
    return ""


def _techniques(obj, under_ttp: bool = False, out=None) -> list[str]:
    """Technique ids in any mitre / attack-pattern / ttp field of obj (at any depth)."""
    out = [] if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _techniques(v, under_ttp or bool(_TTP_KEY.search(str(k))), out)
    elif isinstance(obj, list):
        for v in obj:
            _techniques(v, under_ttp, out)
    elif under_ttp and isinstance(obj, str):
        for t in TECH.findall(obj.upper()):
            if t not in out:
                out.append(t)
    return out


def _actor_refs(item: dict) -> list[tuple[str, str]]:
    """(id, name) of the actors a threat report is about."""
    refs = []
    for key in ("threatActor", "threat_actor", "threatActors", "actors", "actor"):
        v = item.get(key)
        for a in (v if isinstance(v, list) else [v]):
            if isinstance(a, dict) and (a.get("id") or a.get("name")):
                refs.append((str(a.get("id") or ""), _txt(a.get("name"))))
            elif isinstance(a, str) and a:
                refs.append(("", a))
    return refs


def parse_actor(item: dict, kind: str = "") -> dict | None:
    if not isinstance(item, dict):
        return None
    name = _txt(item.get("name"))
    if not name:
        return None
    stat = item.get("stat") if isinstance(item.get("stat"), dict) else {}
    is_apt = item.get("isAPT")
    motivation = _txt(item.get("goals")) or ("Espionage" if is_apt else "Financial gain" if is_apt is False else "")
    targets = ", ".join(x for x in (_txt(stat.get("sectors")), _txt(stat.get("countries")) or _txt(stat.get("regions"))) if x)
    reports = []
    for r in stat.get("reports") or []:
        if isinstance(r, dict):
            reports.append({"id": str(r.get("id") or ""), "name": _txt(r.get("name")),
                            "date": _txt(r.get("datePublished"))})
    return {"id": str(item.get("id") or name), "name": name,
            "aliases": [a for a in (_txt(x) for x in (item.get("aliases") or [])) if a],
            "origin": _txt(item.get("country")), "motivation": motivation, "targets": targets,
            "description": _txt(item.get("description")),
            "first_seen": _txt(stat.get("dateFirstSeen")), "last_seen": _txt(stat.get("dateLastSeen")),
            "techniques": _techniques(item), "reports": reports,
            "kind": kind or ("apt" if is_apt else "hi" if is_apt is False else "")}


def merge_threats(actors: dict[str, dict], threats: list[dict]) -> int:
    """Add each threat report's techniques to the actors it names (by id, else by name). Returns links made."""
    by_name = {a["name"].lower(): a for a in actors.values()}
    links = 0
    for t in threats:
        if not isinstance(t, dict):
            continue
        techs = _techniques(t)
        if not techs:
            continue
        for aid, aname in _actor_refs(t):
            a = actors.get(aid) or by_name.get(aname.lower())
            if a is None:
                continue
            for x in techs:
                if x not in a["techniques"]:
                    a["techniques"].append(x)
            title = _txt(t.get("title")) or _txt(t.get("name"))
            if title and len(a["reports"]) < 50 and not any(r.get("id") == str(t.get("id")) for r in a["reports"]):
                a["reports"].append({"id": str(t.get("id") or ""), "name": title,
                                     "date": _txt(t.get("datePublished")) or _txt(t.get("createdAt"))})
            links += 1
    for a in actors.values():
        a["techniques"].sort()
    return links


def _items(data) -> list[dict]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for k in ("items", "data", "results"):
            if isinstance(data.get(k), list):
                return [x for x in data[k] if isinstance(x, dict)]
        if data.get("name") or data.get("title"):
            return [data]
    return []


def _is_threat(item: dict) -> bool:
    return bool(_actor_refs(item)) and ("mitreMatrix" in item or "title" in item or "indicators" in item)


def parse_export(texts: list[str]) -> dict:
    """Actors (with TTPs) from JSON saved from the TI portal or API: actor lists, threat report lists, or both."""
    actors, threats, errors = {}, [], []
    for i, text in enumerate(texts, 1):
        try:
            data = json.loads(text)
        except ValueError:
            errors.append(f"file {i}: not JSON")
            continue
        for item in _items(data):
            if _is_threat(item):
                threats.append(item)
            else:
                a = parse_actor(item)
                if a:
                    actors[a["id"]] = a
    links = merge_threats(actors, threats)
    return {"actors": sorted(actors.values(), key=lambda a: a["name"].lower()), "threats": len(threats),
            "links": links, "errors": errors}


class Connection:
    """A read-only TI session. The API key lives in this object's request headers only."""

    def __init__(self, username: str, api_key: str, url: str = DEFAULT_URL, verify: bool = True,
                 ca_file: str | None = None, opener=None):
        username = (username or "").strip()
        api_key = (api_key or "").strip()
        if not username or not api_key:
            raise ConnectError("enter the portal user name (e-mail) and the API key")
        auth = base64.b64encode(f"{username}:{api_key}".encode()).decode()
        self.client = Client(url or DEFAULT_URL, {"Authorization": "Basic " + auth,
                                                  "User-Agent": "Artemis-Threat-Hunter"},
                             verify=verify, ca_file=ca_file, opener=opener)
        self.url = self.client.base
        self.username = username

    def test(self) -> None:
        self.client.get_json("/apt/threat_actor/updated", {"limit": 1})

    def walk(self, collection: str, max_pages: int = MAX_PAGES):
        """Every item of a collection's /updated feed, page by page."""
        seq = None
        for _ in range(max_pages):
            params = {"limit": PAGE}
            if seq is not None:
                params["seqUpdate"] = seq
            data = self.client.get_json(f"/{collection}/updated", params)
            items = _items(data)
            yield from items
            nxt = data.get("seqUpdate") if isinstance(data, dict) else None
            if not items or nxt is None or nxt == seq or len(items) < PAGE:
                return
            seq = nxt

    def pull(self, kinds=("apt", "hi"), with_threats: bool = True, max_pages: int = MAX_PAGES) -> dict:
        actors, threats = {}, []
        for k in kinds:
            if k not in KINDS:
                raise ConnectError(f"unknown actor type {k!r}")
            for item in self.walk(f"{k}/threat_actor", max_pages):
                a = parse_actor(item, k)
                if a:
                    actors[a["id"]] = a
            if with_threats:
                threats += [t for t in self.walk(f"{k}/threat", max_pages)]
        links = merge_threats(actors, threats)
        return {"actors": sorted(actors.values(), key=lambda a: a["name"].lower()), "threats": len(threats),
                "links": links, "errors": []}
