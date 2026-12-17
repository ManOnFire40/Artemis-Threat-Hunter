"""Rule library per vendor: the analyst's own saved queries for each target (KATA 7.1, Splunk, CrowdStrike ...),
next to the built-in queries Artemis already writes for that target.

Each saved rule is one JSON file in <data dir>/vendor-rules/:

  id           vr_<slug>_<8 hex>
  target_id    the target the query is written for (any id load_versions knows, Connect SIEM environments included)
  title, description, query
  event        the event kind (process_start ...) when known: conversion keeps the event filter with it
  techniques   ATT&CK ids, tags   free labels
  converted_from  {target_id, rule_id, title} when the rule was made by converting another rule
  created, modified

Export / import format (JSON): {"format": "artemis-vendor-rules/1", "rules": [rule, ...]}. A plain text file
(.txt .spl .kql .aql .sql .cql .xql .s1ql .eql ...) is imported as one rule, its file name as the title.
"""
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

DIR = "vendor-rules"
FORMAT = "artemis-vendor-rules/1"
_ID = re.compile(r"^vr_[a-z0-9_]{1,60}_[0-9a-f]{8}$")
_TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")
MAX_QUERY = 200_000
MAX_RULES_IMPORT = 5_000
TEXT_EXTS = {".txt", ".spl", ".kql", ".aql", ".sql", ".cql", ".xql", ".s1ql", ".eql", ".esql", ".query", ".q",
             ".lql", ".md"}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _text(v, name: str, limit: int = 300, required: bool = False) -> str:
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise ValueError(f"{name} must be text")
    v = v.strip()
    if required and not v:
        raise ValueError(f"{name} is required")
    if len(v) > limit:
        raise ValueError(f"{name} is longer than {limit:,} characters")
    return v


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:40] or "rule"


def _dir(base: Path) -> Path:
    return Path(base) / DIR


def _path(base: Path, rid: str) -> Path:
    if not isinstance(rid, str) or not _ID.match(rid):
        raise ValueError("unknown rule")
    return _dir(base) / f"{rid}.json"


def clean(rule: dict, targets: set[str], events: set[str]) -> dict:
    """Validate an analyst's rule (title, query and target required). Unknown keys are dropped."""
    if not isinstance(rule, dict):
        raise ValueError("a rule must be an object")
    target = rule.get("target_id")
    if target not in targets:
        raise ValueError(f"unknown platform {target!r}")
    query = rule.get("query")
    if not isinstance(query, str) or not query.strip():
        raise ValueError("the query is empty")
    if len(query) > MAX_QUERY:
        raise ValueError("the query is longer than 200,000 characters")
    event = rule.get("event") or None
    if event is not None and event not in events:
        raise ValueError(f"unknown event kind {event!r}")
    techs = rule.get("techniques") or []
    if not isinstance(techs, list) or not all(isinstance(t, str) for t in techs):
        raise ValueError("techniques must be a list of ATT&CK ids")
    techs = sorted({t.strip().upper() for t in techs if t.strip()})
    bad = [t for t in techs if not _TECH.match(t)]
    if bad:
        raise ValueError(f"not an ATT&CK technique id: {', '.join(bad)}")
    tags = rule.get("tags") or []
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise ValueError("tags must be a list of words")
    tags = sorted({t.strip() for t in tags if t.strip()})[:30]
    out = {
        "target_id": target,
        "title": _text(rule.get("title"), "the title", 200, required=True),
        "description": _text(rule.get("description"), "the description", 4000),
        "query": query.strip("\n"),
        "event": event,
        "techniques": techs,
        "tags": [_text(t, "a tag", 60) for t in tags],
    }
    src = rule.get("converted_from")
    if isinstance(src, dict) and src.get("target_id"):
        out["converted_from"] = {"target_id": str(src.get("target_id"))[:80],
                                 "rule_id": str(src.get("rule_id") or "")[:120],
                                 "title": str(src.get("title") or "")[:200]}
    return out


def list_rules(base: Path) -> list[dict]:
    """Every saved rule, newest change first. A broken file is skipped."""
    d = _dir(base)
    out = []
    if not d.is_dir():
        return out
    for p in sorted(d.glob("vr_*.json")):
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(r, dict) and r.get("id") == p.stem:
            out.append(r)
    out.sort(key=lambda r: r.get("modified") or "", reverse=True)
    return out


def get_rule(base: Path, rid: str) -> dict:
    p = _path(base, rid)
    if not p.is_file():
        raise ValueError("the rule no longer exists")
    return json.loads(p.read_text(encoding="utf-8"))


def save_rule(base: Path, rule: dict, targets: set[str], events: set[str]) -> dict:
    """Create (no id) or update (id of a saved rule) a rule. Returns the saved rule."""
    data = clean(rule, targets, events)
    rid = rule.get("id")
    now = _now()
    if rid:
        old = get_rule(base, rid)
        data = {**old, **data, "id": rid, "created": old.get("created") or now, "modified": now}
    else:
        rid = f"vr_{_slug(data['title'])}_{uuid.uuid4().hex[:8]}"
        data = {"id": rid, **data, "created": now, "modified": now}
    _atomic_write(_path(base, rid), json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return data


def delete_rule(base: Path, rid: str) -> None:
    p = _path(base, rid)
    if p.is_file():
        p.unlink()


def export_doc(rules: list[dict]) -> str:
    keep = ("id", "target_id", "title", "description", "query", "event", "techniques", "tags", "converted_from",
            "created", "modified")
    return json.dumps({"format": FORMAT, "exported": _now(),
                       "rules": [{k: r[k] for k in keep if k in r} for r in rules]},
                      indent=2, ensure_ascii=False) + "\n"


def _same(a: dict, b: dict) -> bool:
    return a.get("target_id") == b.get("target_id") and a.get("query", "").strip() == b.get("query", "").strip()


def import_rules(base: Path, docs: list[tuple[str, str]], targets: set[str], events: set[str],
                 detect=None, default_target: str | None = None) -> dict:
    """Import rules from files [(file name, text)]. JSON in the export format brings its own targets; any other
    file is one rule for the platform `detect(text)` names, or for `default_target` when it can't tell.
    A rule whose platform and query are already saved is skipped (not duplicated)."""
    existing = list_rules(base)
    added, skipped, errors = [], 0, []
    for name, text in docs:
        try:
            rules = _rules_in(name, text, default_target, detect)
        except ValueError as e:
            errors.append(f"{name}: {e}")
            continue
        for i, r in enumerate(rules[:MAX_RULES_IMPORT]):
            try:
                c = clean(r, targets, events)
            except ValueError as e:
                errors.append(f"{name}" + (f" rule {i + 1}" if len(rules) > 1 else "") + f": {e}")
                continue
            if any(_same(c, x) for x in existing):
                skipped += 1
                continue
            saved = save_rule(base, c, targets, events)
            existing.append(saved)
            added.append(saved)
    return {"added": added, "skipped": skipped, "errors": errors}


def _rules_in(name: str, text: str, default_target, detect) -> list[dict]:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("the file is empty")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"not valid JSON ({e.msg}, line {e.lineno})")
        if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("rules"), list):
            raise ValueError(f"not an Artemis rule library export ({FORMAT})")
        return [r for r in doc["rules"] if isinstance(r, dict)]
    ext = Path(name).suffix.lower()
    if ext and ext not in TEXT_EXTS:
        raise ValueError(f"{ext} files can't be imported: use a text file with one query, or a rule library "
                         "export (.json)")
    target = (detect(text) if detect else None) or default_target
    if not target:
        raise ValueError("couldn't tell which platform the query is for: open that platform in the library and "
                         "import again")
    return [{"target_id": target, "title": Path(name).stem.replace("_", " ").replace("-", " ").strip() or "Imported",
             "query": text}]
