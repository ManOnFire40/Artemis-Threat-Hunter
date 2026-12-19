"""ATT&CK Enterprise catalog: build from MITRE STIX data; load with an offline fallback."""
import json
from pathlib import Path

from artemis.library import Technique

TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Command and Control", "Exfiltration", "Impact"]
_BY_SHORTNAME = {n.lower().replace(" ", "-"): n for n in TACTIC_ORDER}
_RANK = {n: i for i, n in enumerate(TACTIC_ORDER)}


def _display(phase: str) -> str:
    return _BY_SHORTNAME.get(phase) or phase.replace("-", " ").title()


def _parent(tid: str):
    return tid.split(".")[0] if "." in tid else None


def build_catalog(stix_path: Path) -> dict:
    data = json.loads(Path(stix_path).read_text(encoding="utf-8"))
    version, latest, techniques = None, "", {}
    pattern_ids: dict[str, str] = {}   # STIX id -> technique id, for the groups' "uses" relationships
    for o in data.get("objects", []):
        if o.get("type") == "x-mitre-collection" and o.get("x_mitre_version"):
            version = str(o["x_mitre_version"])
        if o.get("type") != "attack-pattern":
            continue
        latest = max(latest, str(o.get("modified") or ""))
        if o.get("x_mitre_deprecated") or o.get("revoked"):
            continue
        tid = next((r.get("external_id") for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
        if not tid:
            continue
        phases = {_display(p["phase_name"]) for p in o.get("kill_chain_phases", [])
                  if p.get("kill_chain_name") == "mitre-attack"}
        pattern_ids[o.get("id")] = tid
        sub = bool(o.get("x_mitre_is_subtechnique")) or "." in tid
        techniques[tid] = {
            "id": tid, "name": o.get("name", tid),
            "tactics": sorted(phases, key=lambda n: (_RANK.get(n, len(_RANK)), n)),
            "platforms": list(o.get("x_mitre_platforms") or []),
            "is_subtechnique": sub, "parent_id": _parent(tid) if sub else None}
    return {"source": f"mitre-attack {version or latest[:10]}".strip(),
            "techniques": [techniques[k] for k in sorted(techniques)],
            "groups": _groups(data.get("objects", []), pattern_ids)}


def _groups(objects: list, pattern_ids: dict[str, str]) -> list[dict]:
    """ATT&CK groups (intrusion sets) with the techniques they are known to use, for hunt campaigns."""
    groups = {}
    for o in objects:
        if o.get("type") != "intrusion-set" or o.get("x_mitre_deprecated") or o.get("revoked"):
            continue
        gid = next((r.get("external_id") for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
        if gid:
            groups[o["id"]] = {"id": gid, "name": o.get("name", gid),
                               "aliases": [a for a in o.get("aliases") or [] if a != o.get("name")],
                               "techniques": set()}
    for o in objects:
        if (o.get("type") == "relationship" and o.get("relationship_type") == "uses"
                and not o.get("revoked") and not o.get("x_mitre_deprecated")
                and o.get("source_ref") in groups and o.get("target_ref") in pattern_ids):
            groups[o["source_ref"]]["techniques"].add(pattern_ids[o["target_ref"]])
    out = []
    for g in groups.values():
        if g["techniques"]:
            out.append({**g, "techniques": sorted(g["techniques"])})
    return sorted(out, key=lambda g: g["name"].lower())


def load_groups(content_dir: Path) -> list[dict]:
    """The ATT&CK groups saved in attack_catalog.json at build time ([] when the catalog has none)."""
    try:
        data = json.loads((Path(content_dir) / "attack_catalog.json").read_text(encoding="utf-8"))
        return [g for g in data.get("groups") or [] if isinstance(g, dict) and g.get("techniques")]
    except Exception:
        return []


_KIND_PLATFORM = {"cloud_api": "IaaS", "signin": "Identity Provider", "directory_audit": "Identity Provider",
                  "okta": "Identity Provider"}
_OS_PLATFORM = {"linux": "Linux", "macos": "macOS"}


def _platforms(t: Technique) -> list[str]:
    """ATT&CK platforms of a curated technique without the catalog: from its detections (Windows by default)."""
    found = []
    for d in t.detections or []:
        p = _KIND_PLATFORM.get(d.event) or _OS_PLATFORM.get(getattr(d, "os", None) or "") or "Windows"
        if p not in found:
            found.append(p)
    return found or ["Windows"]


def load_catalog(content_dir: Path, curated: list[Technique], auto: list[Technique]) -> tuple[list[dict], str]:
    path = Path(content_dir) / "attack_catalog.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return list(data["techniques"]), str(data.get("source") or "unknown")
        except Exception:  # a bad catalog file falls back like a missing one
            pass
    entries = {}
    for t in auto:
        entries[t.id] = (t.id, "Imported", [])
    for t in curated:
        entries[t.id] = (t.name, t.tactic, _platforms(t))
    out = []
    for tid in sorted(entries):
        name, tactic, platforms = entries[tid]
        out.append({"id": tid, "name": name, "tactics": [tactic], "platforms": platforms,
                    "is_subtechnique": "." in tid, "parent_id": _parent(tid)})
    return out, "fallback"
