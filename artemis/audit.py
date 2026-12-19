"""Analyst roles and the audit log.

Roles (who may do what in this Artemis):
  admin     everything, including roles and team settings
  lead      everything an analyst can, plus deleting others' work, deploying detections and changing team mode
  analyst   hunt, run queries, write hunts, cases and rules, import content
  viewer    read only: browse, copy queries, save reports; nothing that changes data or touches a SIEM

The roster is <data>/roles.json, or roles.json in the team's shared folder when team mode is on (so the whole
team shares one roster). The first person to set it up becomes admin. Roles are a guard rail for a shared
workstation or team folder, not a security boundary against someone who can edit the files.

Audit log: <data>/audit.jsonl (and AUDIT.jsonl in the team folder in team mode), one JSON line per action that
changes something: when, who, role, action, target and a short detail. Each line carries the SHA-256 of the
previous line, so an edited or deleted line breaks the chain and verify() reports where."""
import hashlib
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

ROLES = {"admin": 4, "lead": 3, "analyst": 2, "viewer": 1}
ROLE_LABELS = {"admin": "Admin", "lead": "Lead", "analyst": "Analyst", "viewer": "Viewer (read only)"}
ROLE_HINTS = {"admin": "Everything, including roles and team settings.",
              "lead": "Analyst rights, plus deploying detections, team mode and deleting others' work.",
              "analyst": "Hunt, run queries, write hunts, cases and rules, import content.",
              "viewer": "Read only: browse, copy queries and save reports."}
ROSTER = "roles.json"
LOG = "audit.jsonl"
TEAM_LOG = "AUDIT.jsonl"
_lock = threading.RLock()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _name(v) -> str:
    return " ".join(str(v or "").split())[:80]


def _roster_path(base, team_folder: str = "") -> Path:
    return (Path(team_folder) if team_folder else Path(base)) / ROSTER


def load(base, team_folder: str = "") -> dict:
    try:
        d = json.loads(_roster_path(base, team_folder).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    people = [{"name": _name(p.get("name")), "role": p.get("role") if p.get("role") in ROLES else "analyst"}
              for p in d.get("people") or [] if isinstance(p, dict) and _name(p.get("name"))]
    return {"enabled": bool(d.get("enabled")) and bool(people), "people": people}


def save(base, roster: dict, team_folder: str = "") -> None:
    p = _roster_path(base, team_folder)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(roster, indent=1, ensure_ascii=False), encoding="utf-8")
    tmp.replace(p)


def current_user(base) -> str:
    """Who is at the keyboard: <data>/whoami.json (set in Settings), else the OS user."""
    try:
        n = _name(json.loads((Path(base) / "whoami.json").read_text(encoding="utf-8")).get("name"))
        if n:
            return n
    except (OSError, ValueError):
        pass
    return _name(os.environ.get("USERNAME") or os.environ.get("USER") or "analyst")


def set_current_user(base, name: str) -> str:
    name = _name(name)
    if not name:
        raise ValueError("enter your name")
    (Path(base) / "whoami.json").write_text(json.dumps({"name": name}), encoding="utf-8")
    return name


def role_of(roster: dict, user: str) -> str:
    """The user's role; everyone is admin while roles are off; someone not on the roster is a viewer."""
    if not roster.get("enabled"):
        return "admin"
    for p in roster["people"]:
        if p["name"].lower() == (user or "").lower():
            return p["role"]
    return "viewer"


def allowed(role: str, need: str) -> bool:
    return ROLES.get(role, 0) >= ROLES.get(need, 9)


def update_roster(roster: dict, changes: dict, me: str) -> dict:
    people = {p["name"].lower(): dict(p) for p in roster["people"]}
    for p in changes.get("people") or []:
        n = _name(p.get("name"))
        if not n:
            continue
        if p.get("remove"):
            people.pop(n.lower(), None)
            continue
        role = p.get("role") if p.get("role") in ROLES else "analyst"
        people[n.lower()] = {"name": n, "role": role}
    enabled = bool(changes.get("enabled", roster.get("enabled")))
    if enabled:
        if not people:   # turning roles on: the person doing it becomes admin
            people[me.lower()] = {"name": me, "role": "admin"}
        if not any(p["role"] == "admin" for p in people.values()):
            raise ValueError("keep at least one admin, or nobody can change roles again")
        if me.lower() in people and people[me.lower()]["role"] != "admin" and roster.get("enabled"):
            pass   # an admin may demote themselves as long as another admin remains
    return {"enabled": enabled, "people": sorted(people.values(), key=lambda p: (-ROLES[p["role"]], p["name"].lower()))}


# ---------------------------------------------------------------------------------------------- audit log

def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _last_hash(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 65536))
            tail = fh.read().decode("utf-8", "replace").splitlines()
        last = next((ln for ln in reversed(tail) if ln.strip()), "")
        return _line_hash(last) if last else ""
    except OSError:
        return ""


def _append(path: Path, entry: dict) -> None:
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        e = dict(entry, prev=_last_hash(path))
        line = json.dumps(e, ensure_ascii=False, separators=(",", ":"))
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def record(base, user: str, role: str, action: str, target: str = "", detail: str = "", ok: bool = True,
           team_folder: str = "") -> dict:
    e = {"at": _now(), "user": _name(user), "role": role, "action": str(action)[:80], "target": str(target or "")[:200],
         "detail": re.sub(r"\s+", " ", str(detail or ""))[:400], "ok": bool(ok)}
    _append(Path(base) / LOG, e)
    if team_folder:
        try:
            _append(Path(team_folder) / TEAM_LOG, e)
        except OSError:
            pass
    return e


def read(base, team_folder: str = "", limit: int = 2000, query: str = "") -> list:
    path = (Path(team_folder) / TEAM_LOG) if team_folder and (Path(team_folder) / TEAM_LOG).is_file() else Path(base) / LOG
    out = []
    q = (query or "").lower().strip()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for ln in reversed(lines):
        if not ln.strip():
            continue
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if q and q not in json.dumps(e, ensure_ascii=False).lower():
            continue
        out.append({k: e.get(k) for k in ("at", "user", "role", "action", "target", "detail", "ok")})
        if len(out) >= limit:
            break
    return out


def verify(base, team_folder: str = "") -> dict:
    path = (Path(team_folder) / TEAM_LOG) if team_folder and (Path(team_folder) / TEAM_LOG).is_file() else Path(base) / LOG
    try:
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError:
        return {"ok": True, "entries": 0, "broken_at": None}
    prev = ""
    for i, ln in enumerate(lines, 1):
        try:
            e = json.loads(ln)
        except ValueError:
            return {"ok": False, "entries": len(lines), "broken_at": i, "why": "a line is not valid JSON"}
        if (e.get("prev") or "") != prev:
            return {"ok": False, "entries": len(lines), "broken_at": i,
                    "why": "the line before it was changed or removed"}
        prev = _line_hash(ln)
    return {"ok": True, "entries": len(lines), "broken_at": None}


def csv_text(entries: list) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["when (UTC)", "user", "role", "action", "target", "detail", "ok"])
    for e in entries:
        w.writerow([e.get("at"), e.get("user"), e.get("role"), e.get("action"), e.get("target"), e.get("detail"),
                    "yes" if e.get("ok") else "no"])
    return buf.getvalue()
