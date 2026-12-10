"""My hunts: analyst-saved hunts, stored one YAML file per technique under <data dir>/my-hunts.

A hunt is either `raw` (queries pasted per platform, stored and returned byte-for-byte) or `build`
(a Sigma-style detection compiled to every platform by Artemis).
"""
import copy
import getpass
import os
import re
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

from artemis.library import Detection, Technique, _fields, parse_detection_block
from artemis.yara import YaraRule, compile_check, parse_yara, validate_structure

FORMAT = "artemis-hunts/1"
TECH_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
APP_DIR = "ArtemisThreatHunter"
FALLBACK_DIR = ".artemis-threat-hunter"
_KEYS = ("hunt_id", "technique_id", "title", "description", "false_positives", "author",
         "created", "modified", "mode")
_DUP_MODES = ("keep_both", "replace", "skip")


# ---------------------------------------------------------------- locations

def data_dir() -> Path:
    """ARTEMIS_DATA_DIR, else %LOCALAPPDATA%\\ArtemisThreatHunter, else ~/.artemis-threat-hunter.
    Creates my-hunts/, my-yara/ and my-sigma/ inside it."""
    base = data_base()
    for sub in ("my-hunts", "my-yara", "my-sigma"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base


def data_base() -> Path:
    """Where data_dir() is, without creating anything."""
    env = os.environ.get("ARTEMIS_DATA_DIR")
    local = os.environ.get("LOCALAPPDATA")
    if env:
        base = Path(env)
    elif local:
        base = Path(local) / APP_DIR
    else:
        base = Path.home() / FALLBACK_DIR
    return base


def _bundled_defaults(profiles: Path | None = None):
    """(vocabulary, event_kinds, known target ids) from the bundled content dir, with target overrides
    beside the exe (override_dir) applied as build_payload applies them, so save accepts what the UI shows."""
    from artemis.bundle import override_dir, resource_path
    from artemis.versions import load_versions, load_vocabulary
    content = resource_path("content")
    vocabulary, kinds = load_vocabulary(content)
    from artemis.siem import PROFILE_DIR
    return vocabulary, kinds, {v.id for v in load_versions(content, override_dir(),
                                                         profiles=profiles or data_base() / PROFILE_DIR)}


# ---------------------------------------------------------------- yaml io

_FAST_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # libyaml when present: same data, ~10x faster


def _fast_load(text):
    """yaml.safe_load through libyaml where available. Only for files Artemis wrote itself (my-sigma/index.yaml in
    a batch): libyaml accepts some hand-edited text that SafeLoader rejects, so user-editable files never use it."""
    return yaml.load(text, Loader=_FAST_LOADER)


class _QuotedDumper(yaml.SafeDumper):
    """Fallback dumper: every string double-quoted (always round-trips)."""


def _repr_quoted(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style='"')


_QuotedDumper.add_representer(str, _repr_quoted)


class _BlockDumper(yaml.SafeDumper):
    """Multi-line strings as literal blocks where the emitter allows (it falls back to quoting)."""


def _repr_block(dumper, data):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_BlockDumper.add_representer(str, _repr_block)


def _dump(doc) -> str:
    """Dump readable YAML; verify it loads back identical, else fall back to double-quoted strings."""
    kw = dict(allow_unicode=True, sort_keys=False, default_flow_style=False)
    for dumper in (_BlockDumper, _QuotedDumper):
        text = yaml.dump(doc, Dumper=dumper, **kw)
        if yaml.safe_load(text) == doc:
            return text
    raise ValueError("could not serialise hunt without altering text")


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8", newline="") as f:  # newline="": no \n -> \r\n rewriting
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def _read_doc(path: Path) -> list[dict]:
    """The hunts list of one technique file. Raises ValueError for a corrupt or malformed file."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as e:
        raise ValueError(f"{path.name}: {str(e).splitlines()[0] if str(e) else type(e).__name__}") from e
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("hunts", []), list):
        raise ValueError(f"{path.name}: expected a mapping with a 'hunts' list")
    return data.get("hunts") or []


def _write_file(dirpath: Path, tech_id: str, hunts: list[dict]) -> None:
    path = Path(dirpath) / f"{tech_id}.yaml"
    if hunts:
        _atomic_write(path, _dump({"technique_id": tech_id, "hunts": hunts}))
    elif path.exists():
        path.unlink()


# ---------------------------------------------------------------- validation

_OLDEST = datetime.min.replace(tzinfo=timezone.utc)


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _now() -> str:
    return _fmt(datetime.now(timezone.utc))


def _parse_stamp(v) -> datetime:
    """A `modified`/`created` value as an aware UTC datetime. Accepts YAML datetime/date objects and ISO
    strings ('T' or space separator, 'Z' or an offset; naive = UTC). Missing or unparseable = oldest."""
    if isinstance(v, datetime):
        dt = v
    elif isinstance(v, date):
        dt = datetime(v.year, v.month, v.day)
    elif isinstance(v, str) and v.strip():
        t = v.strip()
        if t[-1:] in ("Z", "z"):
            t = t[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(t)
        except ValueError:
            return _OLDEST
    else:
        return _OLDEST
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _stamp_text(v):
    """Coerce a stored stamp to str-or-None (YAML may hand back datetime/date objects)."""
    if v is None or isinstance(v, str):
        return v
    if isinstance(v, datetime):
        return _fmt(v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v)
    if isinstance(v, date):
        return v.isoformat()
    return str(v)


def _text(h, key, required=False) -> str:
    v = h.get(key)
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise ValueError(f"{key} must be text")
    if required and not v.strip():
        raise ValueError(f"{key} is required")
    return v


def _validate(h, vocabulary, event_kinds, known_targets):
    """Return (normalised hunt dict, Detection-ast or None). Raises ValueError with a readable message."""
    if not isinstance(h, dict):
        raise ValueError("hunt is not a mapping")
    tid = h.get("technique_id")
    if not isinstance(tid, str) or not TECH_ID.fullmatch(tid):
        raise ValueError(f"bad technique id {tid!r} (expected like T1059 or T1059.001)")
    out = {"hunt_id": h.get("hunt_id"), "technique_id": tid,
           "title": _text(h, "title", required=True).strip(),
           "description": _text(h, "description"), "false_positives": _text(h, "false_positives"),
           "author": h.get("author"), "created": _stamp_text(h.get("created")),
           "modified": _stamp_text(h.get("modified"))}
    if out["hunt_id"] is not None and not (isinstance(out["hunt_id"], str) and out["hunt_id"]):
        raise ValueError("hunt_id must be a non-empty string")
    if out["author"] is not None and not isinstance(out["author"], str):
        raise ValueError("author must be text")
    mode = h.get("mode")
    out["mode"] = mode
    ast = None
    if mode == "raw":
        raw = h.get("raw_queries")
        if not isinstance(raw, dict):
            raise ValueError("raw hunt needs raw_queries (a mapping of target id to query)")
        kept = {}
        for target, q in raw.items():
            if known_targets is not None and target not in known_targets:
                raise ValueError(f"unknown target {target!r}")
            if not isinstance(q, str):
                raise ValueError(f"query for {target} must be text")
            if q.strip():
                kept[target] = q  # stored exactly as given
        if not kept:
            raise ValueError("raw hunt needs at least one non-empty query")
        out["raw_queries"] = kept
    elif mode == "build":
        event = h.get("event")
        if not isinstance(event, str) or (event_kinds is not None and event not in event_kinds):
            raise ValueError(f"unknown event {event!r}")
        block = h.get("detection")
        if not isinstance(block, dict):
            raise ValueError("build hunt needs a detection block")
        ast = parse_detection_block(block)
        for f in sorted(set(_fields(ast))):
            if vocabulary is not None and f not in vocabulary:
                raise ValueError(f"unknown field {f!r}")
        out["event"] = event
        out["detection"] = copy.deepcopy(block)
    else:
        raise ValueError(f"mode must be 'raw' or 'build', got {mode!r}")
    return out, ast


def _to_detection(hunt, ast) -> Detection:
    return Detection(
        title=hunt["title"], description=hunt["description"], false_positives=hunt["false_positives"],
        event=hunt.get("event", ""), ast=ast, source="mine", author=hunt.get("author"),
        raw_queries=hunt.get("raw_queries"), hunt_id=hunt["hunt_id"],
        created=hunt.get("created"), modified=hunt.get("modified"))


# ---------------------------------------------------------------- load

class _Copy:
    """One stored copy of a hunt: where it is, the raw dict, and its validation result."""
    __slots__ = ("fname", "label", "raw", "norm", "ast", "error")

    def __init__(self, fname, label, raw, norm, ast, error):
        self.fname, self.label, self.raw, self.norm, self.ast, self.error = fname, label, raw, norm, ast, error

    @property
    def stamp(self) -> datetime:
        return _parse_stamp(self.raw.get("modified")) if isinstance(self.raw, dict) else _OLDEST


def _scan(dirpath: Path, vocabulary, event_kinds):
    """Every hunt in every readable file, in file-name then file order: ([_Copy], [file errors],
    {unreadable file name: text}, {readable file stem: its hunts list}). Each _Copy.raw is the very
    object held in that list, so copies can be matched by identity."""
    copies, file_errors, unreadable, files = [], [], {}, {}
    for path in sorted(Path(dirpath).glob("*.yaml")):
        try:
            hunts = _read_doc(path)
        except ValueError as e:
            file_errors.append(str(e))
            unreadable[path.name] = path.read_text(encoding="utf-8", errors="replace")
            continue
        files[path.stem] = hunts
        for i, h in enumerate(hunts, 1):
            label = h.get("hunt_id") if isinstance(h, dict) and h.get("hunt_id") else f"#{i}"
            try:
                norm, ast = _validate(h, vocabulary, event_kinds, None)
                if not norm["hunt_id"]:
                    raise ValueError("missing hunt_id")
                copies.append(_Copy(path.name, label, h, norm, ast, None))
            except Exception as e:
                copies.append(_Copy(path.name, label, h, None, None, e))
    return copies, file_errors, unreadable, files


def _winners(copies) -> dict:
    """The one copy shown for each hunt id: among copies that pass validation, the newest `modified`
    (parsed as UTC; missing/unparseable = oldest); a tie goes to the first in file-name order.
    Used by load, save, export and import alike."""
    win: dict[str, _Copy] = {}
    for c in copies:
        if c.norm is None:
            continue
        w = win.get(c.norm["hunt_id"])
        if w is None or c.stamp > w.stamp:
            win[c.norm["hunt_id"]] = c
    return win


def load_my_hunts(dirpath: Path, vocabulary: set[str], event_kinds: set[str]) -> tuple[list[Technique], list[str]]:
    """Load every hunt. A bad file or hunt is reported in the errors list; the rest still loads.
    A duplicate hunt_id (e.g. a stale copy left by a crash) keeps the copy with the newest `modified`
    (a tie goes to the first file in name order) and reports the others.
    Returned Techniques carry name = id and an empty tactic; the caller merges them into the catalog."""
    copies, errors, _, _ = _scan(dirpath, vocabulary, event_kinds)
    win = _winners(copies)
    by_tech: dict[str, list[Detection]] = {}
    for c in copies:
        if c.norm is None:
            errors.append(f"{c.fname}: hunt {c.label}: {c.error}")
            continue
        w = win[c.norm["hunt_id"]]
        if w is not c:
            errors.append(f"{c.fname}: hunt {c.label}: duplicate hunt_id (kept the copy in {w.fname})")
            continue
        stem = c.fname[:-len(".yaml")]
        if c.norm["technique_id"] != stem:
            errors.append(f"{c.fname}: hunt {c.label}: filed under {stem} but declares "
                          f"{c.norm['technique_id']}; loaded under {c.norm['technique_id']}")
        by_tech.setdefault(c.norm["technique_id"], []).append(_to_detection(c.norm, c.ast))
    techs = [Technique(id=t, name=t, tactic="", detections=dets) for t, dets in sorted(by_tech.items())]
    return techs, errors


def get_hunt(dirpath: Path, hunt_id: str, *, vocabulary: set[str] | None = None,
             event_kinds: set[str] | None = None) -> dict | None:
    """The stored hunt shown for `hunt_id` (the copy load_my_hunts shows), in saved form with its
    `modified` stamp as text, or None. The editor sends `modified` back so a stale edit is refused."""
    vocabulary, event_kinds, _ = _defaults(vocabulary, event_kinds, set())
    copies, _, _, _ = _scan(Path(dirpath), vocabulary, event_kinds)
    w = _winners(copies).get(hunt_id)
    if w is None:
        return None
    out = {k: w.norm[k] for k in _KEYS}
    for k in ("raw_queries", "event", "detection"):
        if k in w.norm:
            out[k] = copy.deepcopy(w.norm[k])
    return out


# ---------------------------------------------------------------- save / delete

def _id_in_text(hunt_id: str, text: str) -> bool:
    """Exact-token match of an id in raw (possibly corrupt) file text."""
    return bool(re.search(rf"(?<![0-9A-Za-z_-]){re.escape(hunt_id)}(?![0-9A-Za-z_-])", text))


def _holders(dirpath: Path, hunt_id: str):
    """({stem: all hunts of that file} for every readable file holding hunt_id, [names of unreadable
    files whose text contains the id])."""
    held, corrupt = {}, []
    for path in sorted(Path(dirpath).glob("*.yaml")):
        try:
            hunts = _read_doc(path)
        except ValueError:
            if _id_in_text(hunt_id, path.read_text(encoding="utf-8", errors="replace")):
                corrupt.append(path.name)
            continue
        if any(isinstance(h, dict) and h.get("hunt_id") == hunt_id for h in hunts):
            held[path.stem] = hunts
    return held, corrupt


def _without(hunts, hunt_id):
    return [h for h in hunts if not (isinstance(h, dict) and h.get("hunt_id") == hunt_id)]


def _current_user() -> str | None:
    """The Windows user name (USERNAME), else the login name; None when neither can be read."""
    try:
        name = os.environ.get("USERNAME") or getpass.getuser()
    except Exception:
        return None
    return name if isinstance(name, str) and name.strip() else None


def _defaults(vocabulary, event_kinds, known_targets, dirpath: Path | None = None):
    """`dirpath`: the my-hunts folder; environment profiles beside it (Connect SIEM) count as known targets."""
    if vocabulary is None or event_kinds is None or known_targets is None:
        from artemis.siem import PROFILE_DIR
        v, k, t = _bundled_defaults(None if dirpath is None else Path(dirpath).parent / PROFILE_DIR)
        vocabulary = v if vocabulary is None else vocabulary
        event_kinds = k if event_kinds is None else event_kinds
        known_targets = t if known_targets is None else known_targets
    return vocabulary, event_kinds, known_targets


def save_hunt(dirpath: Path, hunt: dict, *, vocabulary: set[str] | None = None,
              event_kinds: set[str] | None = None, known_targets: set[str] | None = None) -> dict:
    """Validate and store a hunt (insert, or update when its hunt_id exists). Returns the saved hunt.

    `vocabulary`, `event_kinds` and `known_targets` (target ids accepted for raw queries) default to the
    bundled content; pass them to validate against other content. Raises ValueError on invalid input,
    refuses to rewrite a technique file that is corrupt (so nothing is lost), and refuses an id that
    only exists inside a corrupt file.

    `author` left out (None) keeps the stored author on update and defaults to the current user name
    (USERNAME, else the login name) on insert.

    Updating replaces the copy load_my_hunts shows (the newest valid copy). When the incoming hunt
    carries `modified` (the version it was edited from) and the stored copy is newer, the save is
    refused rather than overwrite that newer copy. Other copies of the id are removed only when they
    pass validation and have a readable `modified` (or are identical to the shown copy); copies that
    fail validation or whose age is unknown are left in place (load reports them). The new `modified`
    is always later than the shown copy's. The destination is written first, then stale copies are
    removed from other files, so a crash can leave a stale copy but never loses the hunt."""
    vocabulary, event_kinds, known_targets = _defaults(vocabulary, event_kinds, known_targets, dirpath)
    dirpath = Path(dirpath)
    norm, _ = _validate(hunt, vocabulary, event_kinds, known_targets)
    hid = norm["hunt_id"]
    if hid:
        copies, _, unreadable, files = _scan(dirpath, vocabulary, event_kinds)
    else:  # a new hunt gets a fresh id: no other copy can exist, so only its own technique file is read
        copies, unreadable, files = [], {}, {}
    mine = [c for c in copies if hid and isinstance(c.raw, dict) and c.raw.get("hunt_id") == hid]
    corrupt = [n for n, text in unreadable.items() if hid and _id_in_text(hid, text)]
    if corrupt and not mine:
        raise ValueError(f"hunt id {hid} appears in unreadable file {corrupt[0]}; fix or remove it first")
    shown = _winners(mine).get(hid) if hid else None
    if shown is not None and hunt.get("modified") is not None and shown.stamp > _parse_stamp(hunt["modified"]):
        raise ValueError(f"hunt {hid} has a newer copy in {shown.fname} (modified "
                         f"{_stamp_text(shown.raw.get('modified'))}); reload it before saving")
    if not hid:
        norm["hunt_id"] = hid = uuid.uuid4().hex
    if not norm["created"]:
        norm["created"] = (shown.norm["created"] if shown else None) or _now()
    if norm["author"] is None:  # an edit keeps the stored author; a new hunt is by the current user
        norm["author"] = shown.norm["author"] if shown is not None else _current_user()
    stamp = datetime.now(timezone.utc)
    if shown is not None and shown.stamp >= stamp:  # clock behind a stored stamp: still sort newest
        stamp = shown.stamp + timedelta(microseconds=1)
    norm["modified"] = _fmt(stamp)
    saved = {k: norm[k] for k in _KEYS}
    for k in ("raw_queries", "event", "detection"):
        if k in norm:
            saved[k] = norm[k]

    def removable(c):
        return c is shown or (c.norm is not None and (c.stamp != _OLDEST or c.raw == shown.raw))
    drop = {id(c.raw) for c in mine if removable(c)}

    tid = saved["technique_id"]
    path = dirpath / f"{tid}.yaml"
    hunts = files.get(tid)
    if hunts is None:
        hunts = _read_doc(path) if path.exists() else []  # corrupt destination -> ValueError, nothing written
    merged, placed = [], False
    for h in hunts:  # replace the first removable copy in place, drop further removable copies
        if id(h) in drop:
            if not placed:
                merged.append(saved)
                placed = True
        else:
            merged.append(h)
    if not placed:
        merged.append(saved)
    _write_file(dirpath, tid, merged)
    for stem in sorted({c.fname[:-len(".yaml")] for c in mine if id(c.raw) in drop} - {tid}):
        _write_file(dirpath, stem, [h for h in files[stem] if id(h) not in drop])
    return saved


def delete_hunt_report(dirpath: Path, hunt_id: str) -> dict:
    """Remove the hunt from every readable file holding it (stale copies included).
    Returns {"deleted": bool, "unreadable": [files that are corrupt and mention the id]}; copies inside
    unreadable files are left untouched and can resurface once those files are repaired."""
    held, corrupt = _holders(Path(dirpath), hunt_id)
    for stem, hunts in held.items():
        _write_file(Path(dirpath), stem, _without(hunts, hunt_id))
    return {"deleted": bool(held), "unreadable": corrupt}


def delete_hunt(dirpath: Path, hunt_id: str) -> bool:
    """True if a hunt was deleted. Note: copies in corrupt files are not touched and may resurface when
    those files are repaired; use delete_hunt_report to learn about them."""
    return delete_hunt_report(dirpath, hunt_id)["deleted"]


# ---------------------------------------------------------------- sharing

def _export_form(raw: dict) -> dict:
    out = dict(raw)
    for k in ("created", "modified"):
        if k in out:
            out[k] = _stamp_text(out[k])
    return out


def export_hunt_entries(dirpath: Path, *, vocabulary: set[str] | None = None,
                        event_kinds: set[str] | None = None) -> list[dict]:
    """Every stored hunt in its shareable form: exactly one copy per hunt id, the one load_my_hunts shows."""
    if not Path(dirpath).is_dir():
        return []
    vocabulary, event_kinds, _ = _defaults(vocabulary, event_kinds, set())
    copies = _scan(dirpath, vocabulary, event_kinds)[0]
    win = _winners(copies)
    return [_export_form(c.raw) for c in copies if c.norm is not None and win[c.norm["hunt_id"]] is c]


def stored_hunt_ids(dirpath: Path) -> set:
    """Every hunt id with a stored copy (shown, stale or invalid): an imported hunt with one is a duplicate."""
    if not Path(dirpath).is_dir():
        return set()
    copies = _scan(dirpath, None, None)[0]
    return {c.raw.get("hunt_id") for c in copies if isinstance(c.raw, dict)}


def export_hunts(dirpath: Path, out: Path, *, vocabulary: set[str] | None = None,
                 event_kinds: set[str] | None = None, yara_dir: Path | None = None,
                 sigma_dir: Path | None = None) -> int:
    """Write every stored hunt to a shareable file: exactly one copy per hunt id, the one
    load_my_hunts shows. `yara` carries one {technique_id, text} entry per my-yara file under `yara_dir`
    (empty when not given). Returns the number of hunts."""
    hunts = export_hunt_entries(dirpath, vocabulary=vocabulary, event_kinds=event_kinds)
    doc = {"format": FORMAT, "hunts": hunts, "yara": export_yara_entries(yara_dir) if yara_dir is not None else []}
    if sigma_dir is not None:  # `sigma` is optional in the file; old readers ignore it
        from artemis.mysigma import export_sigma_entries
        doc["sigma"] = export_sigma_entries(sigma_dir)
    _atomic_write(Path(out), _dump(doc))
    return len(hunts)


def import_hunts(dirpath: Path, src: Path, on_duplicate: str, *, vocabulary: set[str] | None = None,
                 event_kinds: set[str] | None = None, known_targets: set[str] | None = None,
                 yara_dir: Path | None = None, sigma_dir: Path | None = None) -> dict:
    """Import a shared file. on_duplicate (a hunt_id already stored, or repeated in the file):
    keep_both (imported copy gets a new id), replace, or skip. Nothing is overwritten except on replace.
    Returns {"imported": n, "duplicates": [ids], "errors": [...]}, plus "yara_imported": n and
    "yara_duplicates": [rule names] when `yara_dir` is given, and "sigma_imported": n and
    "sigma_duplicates": [storage ids] when `sigma_dir` is given (the file's optional `sigma` entries; the
    same on_duplicate applies: skip, replace, or keep_both storing under <id>-2 ...). YARA entries go to `yara_dir` when given: a rule whose name is already stored for that
    technique is a duplicate; only `replace` overwrites it (keep_both cannot keep two rules of one name,
    so it keeps the stored one like skip)."""
    if on_duplicate not in _DUP_MODES:
        raise ValueError(f"on_duplicate must be one of {_DUP_MODES}")
    try:
        doc = yaml.safe_load(Path(src).read_text(encoding="utf-8"))
    except Exception as e:
        result = _import_result(yara_dir, sigma_dir)
        result["errors"].append(f"{Path(src).name}: {(str(e).splitlines() or [type(e).__name__])[0]}")
        return result
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("hunts"), list):
        result = _import_result(yara_dir, sigma_dir)
        result["errors"].append(f"{Path(src).name}: not an {FORMAT} file")
        return result
    return import_doc(dirpath, doc, on_duplicate, vocabulary=vocabulary, event_kinds=event_kinds,
                      known_targets=known_targets, yara_dir=yara_dir, sigma_dir=sigma_dir)


def _import_result(yara_dir, sigma_dir) -> dict:
    result = {"imported": 0, "duplicates": [], "errors": []}
    if yara_dir is not None:
        result.update(yara_imported=0, yara_duplicates=[])
    if sigma_dir is not None:
        result.update(sigma_imported=0, sigma_duplicates=[])
    return result


def import_doc(dirpath: Path, doc: dict, on_duplicate: str, *, vocabulary: set[str] | None = None,
               event_kinds: set[str] | None = None, known_targets: set[str] | None = None,
               yara_dir: Path | None = None, sigma_dir: Path | None = None) -> dict:
    """import_hunts for a document already read: its `hunts`, `yara` and `sigma` lists (each optional here)."""
    if on_duplicate not in _DUP_MODES:
        raise ValueError(f"on_duplicate must be one of {_DUP_MODES}")
    result = _import_result(yara_dir, sigma_dir)
    if not isinstance(doc.get("hunts") or [], list):
        result["errors"].append("hunts: expected a list")
        doc = {**doc, "hunts": []}
    dirpath = Path(dirpath)
    dirpath.mkdir(parents=True, exist_ok=True)
    # Any stored copy of an id (shown, stale or invalid) makes an imported hunt a duplicate.
    # Corrupt files can't be parsed: imported ids are matched as exact tokens in their text.
    copies, _, unreadable, _ = _scan(dirpath, None, None)
    known = {c.raw.get("hunt_id") for c in copies if isinstance(c.raw, dict)}
    for i, h in enumerate(doc.get("hunts") or [], 1):
        hid = h.get("hunt_id") if isinstance(h, dict) else None
        try:
            clash = next((n for n, text in unreadable.items() if hid and _id_in_text(hid, text)), None)
            if clash:  # an error (the file can't be read), not a duplicate
                raise ValueError(f"id may already exist in unreadable file {clash}; not imported")
            if hid and hid in known:
                result["duplicates"].append(hid)
                if on_duplicate == "skip":
                    continue
                if on_duplicate == "keep_both":
                    h = {**h, "hunt_id": None}
                else:  # replace: overwrite the stored copy whatever its age, as the user asked
                    h = {**h, "modified": None}
            saved = save_hunt(dirpath, h, vocabulary=vocabulary, event_kinds=event_kinds,
                              known_targets=known_targets)
        except Exception as e:
            result["errors"].append(f"hunt {hid or '#' + str(i)}: {e}")
            continue
        known.add(saved["hunt_id"])
        result["imported"] += 1
    if yara_dir is not None:
        _import_yara(Path(yara_dir), doc.get("yara"), on_duplicate == "replace", result)
    if sigma_dir is not None:
        from artemis.mysigma import import_sigma
        import_sigma(Path(sigma_dir), doc.get("sigma"), on_duplicate, result)
    return result


# ---------------------------------------------------------------- My YARA

def _yara_path(dirpath: Path, technique_id) -> Path:
    if not isinstance(technique_id, str) or not TECH_ID.fullmatch(technique_id):
        raise ValueError(f"invalid technique id {technique_id!r}")
    return Path(dirpath) / f"{technique_id}.yar"


def _read_yara_file(path: Path) -> list[YaraRule]:
    """The rules of one stored file. Raises ValueError for a file that does not parse, so nothing is rewritten."""
    try:
        rules, errors = parse_yara(path.read_text(encoding="utf-8"), "mine")
    except OSError as e:
        raise ValueError(f"{path.name}: {e.strerror or type(e).__name__}") from e
    if errors:
        raise ValueError(errors[0].removeprefix("mine: ") if errors[0].startswith("mine: ") else errors[0])
    return rules


def _compose_yara(blocks: dict[str, str], imports: list[str]) -> str:
    head = "".join(f'import "{m}"\n' for m in imports)
    return head + ("\n" if head else "") + "\n\n".join(blocks.values()) + "\n"


def save_yara(dirpath: Path, technique_id: str, text: str, title: str | None = None, *,
              replace: bool = True) -> dict:
    """Store pasted YARA under my-yara/<technique_id>.yar, appending to what is there and de-duplicating by
    rule name (the new rule takes the old one's place; with replace=False the stored rule is kept).
    Rule text is kept exactly as pasted. Raises ValueError, writing nothing, when the text holds no rule,
    does not parse, a rule is malformed, a condition names a rule that neither the text nor the stored file
    defines, or yara-python (when installed) refuses to compile it. `title` only labels the result.
    Returns {"technique_id", "title", "rules": [names saved], "replaced": [names], "kept": [names]}."""
    path = _yara_path(dirpath, technique_id)
    if not isinstance(text, str) or not text.strip():
        raise ValueError("no YARA rule found")
    new, errors = parse_yara(text, "mine")
    if not new:
        raise ValueError("no YARA rule found" + (f" ({errors[0].removeprefix('mine: ')})" if errors else ""))
    if errors:
        raise ValueError(errors[0].removeprefix("mine: "))
    seen = set()
    for r in new:
        if r.name in seen:
            raise ValueError(f"rule name {r.name} is defined twice in this text")
        seen.add(r.name)
        problem = validate_structure(r)
        if problem:
            raise ValueError(problem)
    old = _read_yara_file(path) if path.exists() else []
    blocks = {r.name: r.own_text for r in old}
    imports = list(dict.fromkeys(m for r in old for m in r.imports))
    replaced, kept, saved = [], [], []
    for r in new:
        if r.name in blocks:
            if not replace:
                kept.append(r.name)
                continue
            replaced.append(r.name)
        blocks[r.name] = r.own_text
        saved.append(r.name)
        imports += [m for m in r.imports if m not in imports]
    merged_text = _compose_yara(blocks, imports)
    merged, errors = parse_yara(merged_text, "mine")
    if errors:
        raise ValueError(errors[0].removeprefix("mine: "))
    for r in merged:
        if not r.standalone:
            raise ValueError(f"rule {r.name} refers to {', '.join(r.unresolved)}, which is not defined")
        if validate_structure(r):
            raise ValueError(validate_structure(r))
    compile_check(merged)
    for r in merged:
        if r.compiled_ok is False:
            raise ValueError(f"rule {r.name} does not compile")
    _atomic_write(path, merged_text)
    return {"technique_id": technique_id, "title": (title or "").strip() or (saved or kept)[0],
            "rules": saved, "replaced": replaced, "kept": kept}


def delete_yara(dirpath: Path, technique_id: str, rule_name: str) -> bool:
    """True if the rule was removed. The file goes when its last rule does. Raises ValueError for a corrupt
    file (left untouched) or when another stored rule of the technique still uses this one."""
    path = _yara_path(dirpath, technique_id)
    if not path.exists():
        return False
    rules = _read_yara_file(path)
    if rule_name not in {r.name for r in rules}:
        return False
    for r in rules:
        if r.name != rule_name and rule_name in r.depends_on:
            raise ValueError(f"rule {rule_name} is used by {r.name}; delete {r.name} first")
    left = [r for r in rules if r.name != rule_name]
    if not left:
        path.unlink()
    else:
        imports = list(dict.fromkeys(m for r in left for m in r.imports))
        _atomic_write(path, _compose_yara({r.name: r.own_text for r in left}, imports))
    return True


def load_my_yara(dirpath: Path) -> tuple[list[YaraRule], list[str]]:
    """Every stored rule as a YaraRule (source "mine", filed under its file's technique), plus errors for
    files that cannot be read, are not named <technique id>.yar or do not parse. The rest still loads."""
    rules, errors = [], []
    dirpath = Path(dirpath)
    if not dirpath.is_dir():
        return rules, errors
    for path in sorted(dirpath.glob("*.yar")):
        if not TECH_ID.fullmatch(path.stem):
            errors.append(f"{path.name}: not named <technique id>.yar; ignored")
            continue
        try:
            got = _read_yara_file(path)
        except ValueError as e:
            errors.append(str(e) if str(e).startswith(path.name) else f"{path.name}: {e}")
            continue
        for r in got:
            r.techniques = [path.stem]
            r.mapping = "filed by you"
        rules += got
    compile_check(rules)
    return rules, errors


def export_yara_entries(dirpath: Path) -> list[dict]:
    """[{technique_id, text}] for every readable my-yara file (one entry per technique)."""
    out = []
    dirpath = Path(dirpath)
    for path in sorted(dirpath.glob("*.yar")) if dirpath.is_dir() else []:
        if TECH_ID.fullmatch(path.stem):
            try:
                _read_yara_file(path)
                out.append({"technique_id": path.stem, "text": path.read_text(encoding="utf-8")})
            except (ValueError, OSError):
                continue
    return out


def count_yara(dirpath: Path) -> int:
    return sum(len(parse_yara(e["text"], "mine")[0]) for e in export_yara_entries(dirpath))


def _import_yara(dirpath: Path, entries, replace: bool, result: dict) -> None:
    if entries is None:
        return
    if not isinstance(entries, list):
        result["errors"].append("yara: expected a list")
        return
    for i, e in enumerate(entries, 1):
        tid = e.get("technique_id") if isinstance(e, dict) else None
        try:
            if not isinstance(e, dict) or not isinstance(e.get("text"), str):
                raise ValueError("expected technique_id and text")
            res = save_yara(dirpath, tid, e["text"], replace=replace)
        except (ValueError, OSError) as exc:  # one bad entry or failed write must not lose the counts
            result["errors"].append(f"yara {tid or '#' + str(i)}: {exc}")
            continue
        result["yara_imported"] += len(res["rules"])
        result["yara_duplicates"] += res["replaced"] + res["kept"]
