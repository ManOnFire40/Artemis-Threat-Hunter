"""Hunt campaigns: a named pack of techniques (a threat actor, a report, an incident) and how far its hunt got.

Each campaign is one JSON file in <data dir>/my-campaigns/. Per technique it keeps a status, a note, the platform
it was hunted on and when:

  todo      not hunted yet
  clean     hunted, nothing found
  findings  hunted, something found (the note says what)
  skipped   not applicable here (the note says why)
"""
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

DIR = "my-campaigns"
STATUSES = ("todo", "clean", "findings", "skipped")
STATUS_LABELS = {"todo": "To do", "clean": "Nothing found", "findings": "Findings", "skipped": "Skipped"}
TECH_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TECH_IN_TEXT = re.compile(r"(?<![A-Za-z0-9])(T\d{4}(?:\.\d{3})?)(?![0-9])", re.I)
_ID = re.compile(r"^cmp_[a-z0-9_]{1,80}$")
MAX_TECHNIQUES = 1000
MAX_TEXT = 20_000


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def techniques_in_text(text: str, catalog_ids: set | None = None) -> tuple[list[str], list[str]]:
    """Technique ids named in free text (a report, a list, a URL list), in order, once. With a catalog, ids it
    does not know are returned separately (a sub-technique it lacks falls back to its parent)."""
    found, unknown = [], []
    for m in _TECH_IN_TEXT.finditer(text or ""):
        tid = m.group(1).upper()
        if catalog_ids is not None and tid not in catalog_ids:
            parent = tid.split(".")[0]
            if parent != tid and parent in catalog_ids:
                tid = parent
            else:
                if tid not in unknown:
                    unknown.append(tid)
                continue
        if tid not in found:
            found.append(tid)
    return found, unknown


def _clean_text(v, name: str, limit: int = 500) -> str:
    if v is None:
        return ""
    if not isinstance(v, str):
        raise ValueError(f"{name} must be text")
    v = v.strip()
    if len(v) > limit:
        raise ValueError(f"{name} is longer than {limit} characters")
    return v


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:40]
    return s or "campaign"


def validate(data: dict, existing: dict | None = None) -> dict:
    """A clean campaign from what the UI sent. Technique entries keep their status unless the UI changed it."""
    if not isinstance(data, dict):
        raise ValueError("a campaign must be a mapping")
    name = _clean_text(data.get("name"), "name", 120)
    if not name:
        raise ValueError("give the campaign a name")
    techs = data.get("techniques")
    if not isinstance(techs, list) or not techs:
        raise ValueError("add at least one technique")
    if len(techs) > MAX_TECHNIQUES:
        raise ValueError(f"a campaign holds at most {MAX_TECHNIQUES} techniques")
    old = {t["id"]: t for t in (existing or {}).get("techniques", [])}
    out, seen = [], set()
    for t in techs:
        entry = {"id": t} if isinstance(t, str) else t
        if not isinstance(entry, dict):
            raise ValueError("each technique must be an id")
        tid = str(entry.get("id") or "").strip().upper()
        if not TECH_ID.match(tid):
            raise ValueError(f"{tid or 'an empty id'} is not a technique id (T1234 or T1234.001)")
        if tid in seen:
            continue
        seen.add(tid)
        base = dict(old.get(tid) or {"id": tid, "status": "todo", "note": "", "platform": None, "updated": None})
        for key in ("status", "note", "platform", "updated"):
            if key in entry:
                base[key] = entry[key]
        if base.get("updated") is not None and not (isinstance(base["updated"], str) and len(base["updated"]) <= 40):
            raise ValueError("updated must be a date and time")
        if base["status"] not in STATUSES:
            raise ValueError(f"unknown status {base['status']!r}")
        base["note"] = _clean_text(base.get("note"), "note", 2000)
        base["id"] = tid
        out.append(base)
    camp = {
        "id": (existing or {}).get("id"),
        "name": name,
        "actor": _clean_text(data.get("actor"), "actor", 120),
        "reference": _clean_text(data.get("reference"), "reference", 1000),
        "description": _clean_text(data.get("description"), "description", MAX_TEXT),
        "created": (existing or {}).get("created") or _now(),
        "modified": _now(),
        "techniques": out,
    }
    return camp


def _dir(base: Path) -> Path:
    return Path(base) / DIR


def _path(base: Path, cid: str) -> Path:
    if not isinstance(cid, str) or not _ID.match(cid):
        raise ValueError("unknown campaign")
    return _dir(base) / f"{cid}.json"


def load(base: Path, cid: str) -> dict:
    p = _path(base, cid)
    if not p.is_file():
        raise ValueError("this campaign no longer exists")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("techniques"), list):
        raise ValueError(f"{p.name} is not a campaign file")
    data["id"] = cid
    return data


def progress(camp: dict) -> dict:
    counts = {s: 0 for s in STATUSES}
    for t in camp.get("techniques", []):
        counts[t.get("status") if t.get("status") in counts else "todo"] += 1
    counts["total"] = len(camp.get("techniques", []))
    counts["done"] = counts["total"] - counts["todo"]
    return counts


def list_all(base: Path | None) -> tuple[list[dict], list[str]]:
    """Summaries (id, name, actor, progress, modified), newest first, and the files that could not be read."""
    if base is None or not _dir(base).is_dir():
        return [], []
    out, errors = [], []
    for p in sorted(_dir(base).glob("cmp_*.json")):
        try:
            c = load(base, p.stem)
            out.append({"id": c["id"], "name": c.get("name") or p.stem, "actor": c.get("actor") or "",
                        "modified": c.get("modified") or "", "progress": progress(c)})
        except Exception as e:
            errors.append(f"{p.name}: {e}")
    out.sort(key=lambda c: c["modified"], reverse=True)
    return out, errors


def save(base: Path, data: dict) -> dict:
    cid = data.get("id") if isinstance(data, dict) else None
    existing = load(base, cid) if cid else None
    camp = validate(data, existing)
    if not cid:
        cid = f"cmp_{_slug(camp['name'])}_{uuid.uuid4().hex[:6]}"
    camp["id"] = cid
    _atomic_write(_path(base, cid), json.dumps(camp, indent=2, ensure_ascii=False) + "\n")
    return camp


def set_status(base: Path, cid: str, tid: str, status: str, note: str | None = None,
               platform: str | None = None) -> dict:
    camp = load(base, cid)
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r}")
    for t in camp["techniques"]:
        if t["id"] == tid:
            t["status"] = status
            if note is not None:
                t["note"] = _clean_text(note, "note", 2000)
            if status == "todo":
                t["platform"], t["updated"] = None, None
            else:
                t["platform"], t["updated"] = platform, _now()
            break
    else:
        raise ValueError(f"{tid} is not in this campaign")
    camp["modified"] = _now()
    _atomic_write(_path(base, cid), json.dumps(camp, indent=2, ensure_ascii=False) + "\n")
    return camp


def delete(base: Path, cid: str) -> None:
    p = _path(base, cid)
    if p.is_file():
        p.unlink()


def report(camp: dict, names: dict[str, str], cards: dict[str, list[dict]], platform_label: str) -> str:
    """The campaign as a Markdown hunt sheet: progress, then each technique with its status, note and queries."""
    pr = progress(camp)
    lines = [f"# {camp['name']}", ""]
    if camp.get("actor"):
        lines.append(f"**Threat actor:** {camp['actor']}  ")
    if camp.get("reference"):
        lines.append(f"**Reference:** {camp['reference']}  ")
    lines.append(f"**Platform:** {platform_label}  ")
    lines.append(f"**Progress:** {pr['done']} of {pr['total']} hunted ({pr['findings']} with findings, "
                 f"{pr['clean']} nothing found, {pr['skipped']} skipped)")
    if camp.get("description"):
        lines += ["", camp["description"]]
    for t in camp["techniques"]:
        lines += ["", f"## {t['id']} {names.get(t['id'], '')}".rstrip(), "",
                  f"Status: **{STATUS_LABELS[t['status']]}**" + (f" (on {t['platform']}, {t['updated'][:10]})"
                                                                 if t.get("updated") and t.get("platform") else "")]
        if t.get("note"):
            lines += ["", f"> {t['note']}"]
        qs = [c for c in cards.get(t["id"], []) if c.get("query")]
        if not qs:
            lines += ["", f"_No query for this technique on {platform_label}._"]
        for c in qs:
            lines += ["", f"### {c['title']}", "", "```", c["query"], "```"]
    return "\n".join(lines) + "\n"
