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
        sub = bool(o.get("x_mitre_is_subtechnique")) or "." in tid
        techniques[tid] = {
            "id": tid, "name": o.get("name", tid),
            "tactics": sorted(phases, key=lambda n: (_RANK.get(n, len(_RANK)), n)),
            "platforms": list(o.get("x_mitre_platforms") or []),
            "is_subtechnique": sub, "parent_id": _parent(tid) if sub else None}
    return {"source": f"mitre-attack {version or latest[:10]}".strip(),
            "techniques": [techniques[k] for k in sorted(techniques)]}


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
        entries[t.id] = (t.name, t.tactic, ["Windows"])
    out = []
    for tid in sorted(entries):
        name, tactic, platforms = entries[tid]
        out.append({"id": tid, "name": name, "tactics": [tactic], "platforms": platforms,
                    "is_subtechnique": "." in tid, "parent_id": _parent(tid)})
    return out, "fallback"
