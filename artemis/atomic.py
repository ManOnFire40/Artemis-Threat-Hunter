"""Attack simulation check: link hunts to Atomic Red Team tests and record whether a hunt catches the technique.

Atomic Red Team (Red Canary, MIT licence, https://github.com/redcanaryco/atomic-red-team) is a library of small
tests, one or more per ATT&CK technique. Artemis ships an index of them (content/atomic_tests.json, built from the
project's atomics/Indexes/index.yaml) and can update it from GitHub.

Artemis never runs a test itself. The analyst runs it in a lab (Invoke-AtomicTest on Windows, or the shown
commands), notes the time, then checks the hunt: Run the hunt on the connected platform over the time since the test
(caught = at least one row), or record the result by hand. Each check is kept in <data>/atomic-validations.json, and
techniques with a hunt proven to catch them show as validated in Coverage and in the reports.
"""
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis.myhunts import _atomic_write

INDEX_FILE = "atomic_tests.json"
DATA_DIR = "atomic"
VALIDATIONS = "atomic-validations.json"
INDEX_URL = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/Indexes/index.yaml"
SOURCE_URL = "https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/{tid}/{tid}.md"
RESULTS = ("caught", "missed", "partial")
MAX_VALIDATIONS = 5000
_TID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
PLATFORM_LABELS = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "office-365": "Microsoft 365",
                   "azure-ad": "Entra ID", "iaas:aws": "AWS", "iaas:azure": "Azure", "iaas:gcp": "Google Cloud",
                   "google-workspace": "Google Workspace", "containers": "Containers", "saas": "SaaS", "esxi": "ESXi"}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_index(index_yaml: str) -> dict:
    """The compact index Artemis ships, from Atomic Red Team's atomics/Indexes/index.yaml text."""
    data = yaml.safe_load(index_yaml)
    if not isinstance(data, dict):
        raise ValueError("not an Atomic Red Team index (expected tactics at the top level)")
    out: dict = {}
    for techs in data.values():
        for tid, t in (techs or {}).items():
            if not _TID.match(str(tid)) or tid in out or not isinstance(t, dict):
                continue
            tests = []
            for i, a in enumerate(t.get("atomic_tests") or [], 1):
                if not isinstance(a, dict):
                    continue
                ex = a.get("executor") or {}
                args = {}
                for k, v in (a.get("input_arguments") or {}).items():
                    if isinstance(v, dict):
                        args[str(k)] = str(v.get("default", ""))[:200]
                tests.append({"n": i, "name": str(a.get("name") or f"Test {i}")[:200],
                              "guid": str(a.get("auto_generated_guid") or ""),
                              "platforms": [str(p) for p in a.get("supported_platforms") or []],
                              "executor": str(ex.get("name") or ""), "elevation": bool(ex.get("elevation_required")),
                              "command": str(ex.get("command") or ex.get("steps") or "")[:1200],
                              "cleanup": str(ex.get("cleanup_command") or "")[:500], "args": args,
                              "description": " ".join(str(a.get("description") or "").split())[:500]})
            if tests:
                out[str(tid)] = {"name": str(t.get("display_name") or tid), "tests": tests}
    if not out:
        raise ValueError("the index holds no atomic tests")
    return {"source": "Atomic Red Team (Red Canary, MIT licence)", "url": "https://github.com/redcanaryco/atomic-red-team",
            "built": _now(), "techniques": out}


def load_index(content_dir, data_dir=None) -> dict:
    """The updated index in the data folder when there is one, else the bundled one."""
    for p in ([Path(data_dir) / DATA_DIR / INDEX_FILE] if data_dir else []) + [Path(content_dir) / INDEX_FILE]:
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("techniques"), dict):
                doc["updated_copy"] = p.parent.name == DATA_DIR
                return doc
        except (OSError, ValueError):
            continue
    return {"techniques": {}, "built": None, "updated_copy": False}


def save_index(data_dir, doc: dict) -> None:
    _atomic_write(Path(data_dir) / DATA_DIR / INDEX_FILE, json.dumps(doc, ensure_ascii=False, separators=(",", ":")))


def tests_for(index: dict, tid: str, os_filter: str | None = None) -> dict:
    """The tests for a technique: its own, and (for a parent) those of its sub-techniques, with Invoke-AtomicTest
    commands. os_filter: "windows" / "linux" / "macos" keeps the tests that support it."""
    tid = (tid or "").strip().upper()
    if not _TID.match(tid):
        raise ValueError("enter an ATT&CK technique ID such as T1003.001")
    techs = index.get("techniques") or {}
    ids = [tid] + ([] if "." in tid else sorted(k for k in techs if k.startswith(tid + ".")))
    groups = []
    for t in ids:
        entry = techs.get(t)
        if not entry:
            continue
        tests = []
        for x in entry["tests"]:
            if os_filter and os_filter not in x.get("platforms", []):
                continue
            tests.append({**x, "technique_id": t,
                          "platform_labels": [PLATFORM_LABELS.get(p, p) for p in x.get("platforms", [])],
                          "invoke": invoke(t, x), "source": SOURCE_URL.format(tid=t)})
        if tests:
            groups.append({"technique_id": t, "name": entry.get("name", t), "tests": tests})
    parent = tid.split(".")[0]
    return {"technique_id": tid, "groups": groups, "count": sum(len(g["tests"]) for g in groups),
            "parent_has_tests": "." in tid and parent in techs}


def invoke(tid: str, test: dict) -> dict:
    """PowerShell Invoke-AtomicTest commands (Invoke-AtomicRedTeam module) for one test."""
    sel = f"-TestGuids {test['guid']}" if test.get("guid") else f"-TestNumbers {test.get('n', 1)}"
    base = f"Invoke-AtomicTest {tid} {sel}"
    return {"prereqs": f"{base} -GetPrereqs", "run": base, "cleanup": f"{base} -Cleanup",
            "details": f"Invoke-AtomicTest {tid} {sel} -ShowDetails"}


# ---------------------------------------------------------------- validations

def _vpath(base) -> Path:
    return Path(base) / VALIDATIONS


def list_validations(base) -> list:
    try:
        data = json.loads(_vpath(base).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [v for v in data.get("validations", []) if isinstance(v, dict)] if isinstance(data, dict) else []


def _write(base, items: list) -> None:
    _atomic_write(_vpath(base), json.dumps({"version": 1, "validations": items[-MAX_VALIDATIONS:]},
                                           indent=1, ensure_ascii=False) + "\n")


def record(base, entry: dict) -> dict:
    """Keep one check. entry: technique_id, result (caught / missed / partial), target_id, hunt_title, query,
    test_guid, test_name, ran_at (when the test ran), hits, mode ("live" or "manual"), note, analyst."""
    tid = str(entry.get("technique_id") or "").strip().upper()
    if not _TID.match(tid):
        raise ValueError("enter an ATT&CK technique ID such as T1003.001")
    result = entry.get("result")
    if result not in RESULTS:
        raise ValueError("the result must be caught, missed or partial")
    guid = str(entry.get("test_guid") or "").lower()
    if guid and not _GUID.match(guid):
        raise ValueError("unknown Atomic test")
    try:
        hits = None if entry.get("hits") is None else max(0, int(entry["hits"]))
    except (TypeError, ValueError):
        hits = None
    v = {"id": secrets.token_hex(6), "technique_id": tid, "result": result,
         "test_guid": guid or None, "test_name": str(entry.get("test_name") or "")[:200] or None,
         "target_id": str(entry.get("target_id") or "")[:80] or None,
         "hunt_title": str(entry.get("hunt_title") or "")[:200] or None,
         "query": str(entry.get("query") or "")[:20000] or None,
         "ran_at": str(entry.get("ran_at") or "")[:40] or None, "checked_at": _now(), "hits": hits,
         "mode": "live" if entry.get("mode") == "live" else "manual",
         "note": str(entry.get("note") or "")[:1000], "analyst": str(entry.get("analyst") or "")[:120]}
    items = list_validations(base)
    items.append(v)
    _write(base, items)
    return v


def delete_validation(base, vid: str) -> None:
    items = list_validations(base)
    keep = [v for v in items if v.get("id") != vid]
    if len(keep) == len(items):
        raise ValueError("no such check")
    _write(base, keep)


def status(base, target_id: str | None = None) -> dict:
    """{technique id: {"result": latest result, "caught": n, "missed": n, "last": checked_at, "tests": [guids]}}
    for one platform (or all). A technique is validated when its latest check on that platform caught it."""
    out: dict = {}
    for v in sorted(list_validations(base), key=lambda x: x.get("checked_at") or ""):
        if target_id and v.get("target_id") not in (target_id, None):
            continue
        s = out.setdefault(v["technique_id"], {"result": None, "caught": 0, "missed": 0, "partial": 0, "last": None,
                                                "tests": []})
        s[v["result"]] += 1
        s["result"], s["last"] = v["result"], v.get("checked_at")
        if v.get("test_guid") and v["test_guid"] not in s["tests"]:
            s["tests"].append(v["test_guid"])
    return out


def window_for(ran_at: str | None, now: datetime | None = None) -> str:
    """The smallest live-run window that covers the time since the test ran."""
    now = now or datetime.now(timezone.utc)
    try:
        t = datetime.strptime(str(ran_at), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return "24h"
    hours = (now - t).total_seconds() / 3600
    return "1h" if hours <= 1 else "24h" if hours <= 24 else "7d" if hours <= 24 * 7 else "30d"
