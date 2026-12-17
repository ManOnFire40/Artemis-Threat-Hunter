"""Threat actor profiles: who they are, the ATT&CK techniques they use, and a hunt plan for them.

Profiles come from three places, listed in this order:
  built-in   content/threat_actors.json: well-known groups from MITRE ATT&CK, with origin, motivation and targets
  catalog    the other ATT&CK groups in attack_catalog.json (the full catalog is added at build time)
  imported   profiles you pulled from Group-IB Threat Intelligence or imported from a file, kept in the data folder
             (<data>/threat-actors/<source>.json). An imported profile with the same name as a built-in one is
             shown next to it, so the TTPs of both stay visible.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

DIR = "threat-actors"
TECH = re.compile(r"T\d{4}(?:\.\d{3})?")
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,120}$")
MAX_TEXT = 4000


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(v, limit=500) -> str:
    return re.sub(r"\s+", " ", v).strip()[:limit] if isinstance(v, str) else ""


def _techs(values) -> list[str]:
    out = []
    for v in values or []:
        for t in TECH.findall(str(v).upper()):
            if t not in out:
                out.append(t)
    return sorted(out)


def normalize(p: dict, source: str) -> dict | None:
    """A clean profile; None when it has no name."""
    if not isinstance(p, dict):
        return None
    name = _clean(p.get("name"), 120)
    if not name:
        return None
    pid = str(p.get("id") or "").strip()
    if not _ID.match(pid):
        pid = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:60] or "actor"
    aliases = [a for a in (_clean(x, 120) for x in (p.get("aliases") or []) if isinstance(x, str)) if a and a != name]
    return {"id": pid if source == "mitre" or pid.startswith(source + ":") else f"{source}:{pid}",
            "name": name, "aliases": aliases[:30],
            "origin": _clean(p.get("origin"), 200), "motivation": _clean(p.get("motivation"), 200),
            "targets": _clean(p.get("targets"), 500), "description": _clean(p.get("description"), MAX_TEXT),
            "url": p.get("url") if isinstance(p.get("url"), str) and p["url"].startswith("https://") else "",
            "first_seen": _clean(p.get("first_seen"), 40), "last_seen": _clean(p.get("last_seen"), 40),
            "techniques": _techs(p.get("techniques")), "software": [_clean(s, 120) for s in (p.get("software") or [])
                                                                    if isinstance(s, str)][:60],
            "reports": [r for r in (p.get("reports") or []) if isinstance(r, dict)][:50],
            "source": source}


def load_builtin(content_dir: Path) -> tuple[list[dict], dict, str]:
    """(profiles, technique names {id: {name, tactics}}, source label) from content/threat_actors.json."""
    try:
        data = json.loads((Path(content_dir) / "threat_actors.json").read_text(encoding="utf-8"))
    except Exception:
        return [], {}, ""
    out = [p for p in (normalize(a, "mitre") for a in data.get("actors") or []) if p]
    return out, data.get("techniques") or {}, str(data.get("source") or "")


def _dir(base: Path) -> Path:
    return Path(base) / DIR


def load_imported(base: Path | None) -> list[dict]:
    if base is None or not _dir(base).is_dir():
        return []
    out = []
    for f in sorted(_dir(base).glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        src = str(data.get("source") or f.stem)
        for a in data.get("actors") or []:
            p = normalize(a, src)
            if p:
                p["imported"] = data.get("imported") or ""
                out.append(p)
    return out


def all_profiles(content_dir: Path, base: Path | None, catalog_groups: list | None = None) -> list[dict]:
    built, _, _ = load_builtin(content_dir)
    # The Intel feed's ATT&CK refresh (<data>/intel/attack_groups.json) brings each group's latest techniques.
    from artemis.intel_store import attack_groups
    fresh = [g for g in (attack_groups(base).get("groups") or []) if isinstance(g, dict) and g.get("id")]
    if fresh:
        by_id = {g["id"]: g for g in fresh}
        for p in built:
            g = by_id.get(p["id"])
            if g:
                p["techniques"] = sorted(set(p["techniques"]) | set(_techs(g.get("techniques"))))
        catalog_groups = fresh
    names = {p["name"].lower() for p in built} | {a.lower() for p in built for a in p["aliases"]}
    extra = []
    for g in catalog_groups or []:
        if str(g.get("name") or "").lower() in names:
            continue
        p = normalize({**g, "url": f"https://attack.mitre.org/groups/{g.get('id')}/"}, "mitre")
        if p:
            p["catalog_only"] = True
            extra.append(p)
    return built + sorted(extra, key=lambda p: p["name"].lower()) + load_imported(base)


def save_imported(base: Path, source: str, profiles: list[dict], replace_ids: bool = True) -> int:
    """Store profiles from a source (merged with what that source already holds, by id). Returns the count."""
    if not re.fullmatch(r"[a-z0-9_-]{1,40}", source):
        raise ValueError("bad source name")
    path = _dir(base) / f"{source}.json"
    old = {}
    if path.is_file():
        try:
            old = {a["id"]: a for a in json.loads(path.read_text(encoding="utf-8")).get("actors") or []}
        except Exception:
            old = {}
    for p in profiles:
        q = normalize(p, source)
        if q:
            old[q["id"]] = q
    _atomic_write(path, json.dumps({"format": "artemis-actors/1", "source": source, "imported": _now(),
                                    "actors": sorted(old.values(), key=lambda a: a["name"].lower())},
                                   indent=1, ensure_ascii=False))
    return len(profiles)


def forget(base: Path, source: str) -> None:
    if not re.fullmatch(r"[a-z0-9_-]{1,40}", source):
        raise ValueError("bad source name")
    p = _dir(base) / f"{source}.json"
    if p.is_file():
        p.unlink()


def summary(p: dict, covered: set | None = None) -> dict:
    out = {k: p.get(k) for k in ("id", "name", "aliases", "origin", "motivation", "source")}
    out["techniques"] = len(p["techniques"])
    if covered is not None:
        out["huntable"] = sum(1 for t in p["techniques"] if t in covered)
    return out
