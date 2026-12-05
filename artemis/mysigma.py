"""My Sigma: analyst-saved Sigma rules, stored under <data dir>/my-sigma.

Each rule is one file holding the exact text the analyst supplied (written and read as bytes, never
modified). `index.yaml` maps storage id -> {techniques, created, modified, author[, file]}; it records the
techniques chosen beside a rule and the file name when that differs from the storage id (the id is made
filesystem-safe for the file name only). The rule file is written first, then the index, both atomically.
A rule file without an index entry still loads, with techniques from its tags.
"""
import os
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from artemis.myhunts import (TECH_ID, _current_user, _dump, _atomic_write, _fast_load, _fmt, _now, _OLDEST,
                             _parse_stamp, _stamp_text)
from artemis.sigma_rules import parse_sigma, rule_from_text, techniques_from_tags, text_rule_id

INDEX = "index.yaml"
_LOCK = threading.RLock()  # index read-modify-write (save/delete/import) in this process
_MODES = ("error", "replace", "keep_both")
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
_SAFE_FILE = re.compile(r"[A-Za-z0-9._-]{1,150}\.yml")


class DuplicateError(ValueError):
    """A rule with this storage id is already stored (on_duplicate="error")."""


def _file_stem(rule_id: str) -> str:
    """A Windows-safe file stem for a storage id (the id itself is never changed)."""
    s = re.sub(r"[^A-Za-z0-9._-]", "_", rule_id)[:100].rstrip(". ")
    if not s or s.startswith("."):
        s = "_" + s
    if s.split(".")[0].lower() in _RESERVED:
        s = "_" + s
    return s


def _default_file(rule_id: str) -> str:
    return _file_stem(rule_id) + ".yml"


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


# ---------------------------------------------------------------- index

def _read_index(dirpath: Path, fast: bool = False) -> tuple[dict, str | None]:
    """(entries, error). A missing index is {}; a corrupt one is ({}, message)."""
    path = Path(dirpath) / INDEX
    if not path.exists():
        return {}, None
    try:
        data = (_fast_load if fast else yaml.safe_load)(path.read_bytes().decode("utf-8"))
    except Exception as e:
        return {}, f"{INDEX}: {(str(e).splitlines() or [type(e).__name__])[0]}; rules load from their tags"
    if data is None:
        return {}, None
    if not isinstance(data, dict):
        return {}, f"{INDEX}: expected a mapping of rule id to entry; rules load from their tags"
    return {str(k): v for k, v in data.items()}, None


def _dump_index(doc: dict) -> str:
    """The index as YAML. libyaml's emitter when present (a bulk import rewrites the index once per rule, so the
    pure-Python emitter makes thousands of rules take hours); the result is verified to load back identical,
    else the readable dumper is used."""
    cls = getattr(yaml, "CSafeDumper", None)
    if cls is not None:
        try:
            text = yaml.dump(doc, Dumper=cls, allow_unicode=True, sort_keys=False, default_flow_style=False)
            if yaml.safe_load(text) == doc:  # the loader the app reads it with
                return text
        except Exception:
            pass
    return _dump(doc)


def _write_index(dirpath: Path, index: dict, fast: bool = False) -> None:
    doc = dict(sorted(index.items()))
    _atomic_write(Path(dirpath) / INDEX, _dump_index(doc) if fast else _dump(doc))


def _entry_techniques(entry) -> tuple[list[str], str | None]:
    if not isinstance(entry, dict):
        return [], "entry is not a mapping"
    techs = entry.get("techniques")
    if techs is None:
        return [], None
    if not isinstance(techs, list) or not all(isinstance(t, str) and TECH_ID.fullmatch(t.strip().upper())
                                              for t in techs):
        return [], "bad techniques list"
    return list(dict.fromkeys(t.strip().upper() for t in techs)), None


def _entry_file(rule_id: str, entry) -> str:
    f = entry.get("file") if isinstance(entry, dict) else None
    if isinstance(f, str) and _SAFE_FILE.fullmatch(f):
        return f
    return _default_file(rule_id)


# ---------------------------------------------------------------- scan / load

def _scan(dirpath: Path) -> tuple[list[dict], list[str], dict, str | None]:
    """([record], errors, index entries, index error). A record is {rule_id, file, text, rule, entry}.
    Never raises."""
    dirpath = Path(dirpath)
    records, errors = [], []
    index, index_err = _read_index(dirpath)
    if index_err:
        errors.append(index_err)
    try:
        names = sorted(p.name for p in dirpath.glob("*.yml"))
    except OSError as e:
        return [], [f"my-sigma: {e.strerror or type(e).__name__}"], index, index_err
    claimed: dict[str, tuple[str, object]] = {}
    for sid, entry in index.items():
        claimed.setdefault(_entry_file(sid, entry), (sid, entry))
    for sid, entry in index.items():
        if _entry_file(sid, entry) not in names:
            errors.append(f"{INDEX}: entry {sid} has no rule file {_entry_file(sid, entry)}; ignored")
    seen: set[str] = set()
    for name in names:
        sid, entry = claimed.get(name, (None, None))
        try:
            text = (dirpath / name).read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            errors.append(f"{name}: cannot read ({getattr(e, 'strerror', None) or type(e).__name__})")
            continue
        techs: list[str] = []
        if sid is not None:
            techs, bad = _entry_techniques(entry)
            if bad:
                errors.append(f"{INDEX}: entry {sid}: {bad}; using the rule's tags")
        try:
            rule = rule_from_text(text, "mine", origin=name)
        except Exception as e:
            errors.append(f"{name}: {e}")
            continue
        if techs:  # the stored list is authoritative; tags only mark where a technique came from
            tagged = set(rule.techniques)
            rule.mapping = {t: f"tag attack.{t.lower()}" if t in tagged else "filed by you" for t in techs}
            rule.techniques = list(rule.mapping)
            rule.resolved_techniques = list(rule.mapping)
        if sid is None:  # orphan file: the storage id is the text id unless the file name says otherwise
            stem = name[:-len(".yml")]
            sid = rule.rule_id if _file_stem(rule.rule_id) == stem else stem
        if not rule.techniques:
            errors.append(f"{name}: no technique (no attack.tNNNN tag and none chosen); not loaded")
            continue
        if sid in seen:
            errors.append(f"{name}: duplicate rule id {sid}; ignored")
            continue
        seen.add(sid)
        rule.rule_id = sid
        records.append({"rule_id": sid, "file": name, "text": text, "rule": rule,
                        "entry": entry if isinstance(entry, dict) else {}})
    return records, errors, index, index_err


def load_my_sigma(dirpath: Path) -> tuple[list, list[str]]:
    """Every stored rule as a SigmaRule (source "mine") plus errors for what could not load. Never raises."""
    try:
        records, errors, _, _ = _scan(dirpath)
    except Exception as e:  # defensive: load must never stop the app starting
        return [], [f"my-sigma: {type(e).__name__}: {e}"]
    rules = []
    for rec in records:
        r, e = rec["rule"], rec["entry"]
        author = e.get("author")
        r.author = author if isinstance(author, str) and author else r.author
        r.created, r.modified = _stamp_text(e.get("created")), _stamp_text(e.get("modified"))
        rules.append(r)
    return rules, errors


def _form(rec: dict) -> dict:
    r, e = rec["rule"], rec["entry"]
    author = e.get("author")
    return {"rule_id": rec["rule_id"], "text": rec["text"], "techniques": list(r.techniques),
            "author": author if isinstance(author, str) and author else None,
            "created": _stamp_text(e.get("created")), "modified": _stamp_text(e.get("modified"))}


def get_sigma(dirpath: Path, rule_id: str) -> dict | None:
    """{rule_id, text, techniques, author, created, modified} for a stored rule, or None."""
    try:
        records = _scan(dirpath)[0]
    except Exception:
        return None
    return next((_form(r) for r in records if r["rule_id"] == rule_id), None)


def export_sigma_entries(dirpath: Path) -> list[dict]:
    """One entry per loadable stored rule, ordered by storage id."""
    try:
        records = _scan(dirpath)[0]
    except Exception:
        return []
    return [_form(r) for r in sorted(records, key=lambda r: r["rule_id"])]


# ---------------------------------------------------------------- save / delete

def _clean_techniques(techniques) -> list[str]:
    out = []
    for t in techniques or []:
        u = t.strip().upper() if isinstance(t, str) else ""
        if not TECH_ID.fullmatch(u):
            raise ValueError(f"bad technique id {t!r} (expected like T1059 or T1059.001)")
        if u not in out:
            out.append(u)
    return out


def _prepare(text, techniques, rule_id, on_duplicate):
    """Validate a save request: (utf-8 bytes, chosen techniques, storage id). Raises ValueError, writes nothing."""
    if on_duplicate not in _MODES:
        raise ValueError(f"on_duplicate must be one of {_MODES}")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("no Sigma rule text")
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("rule text is not valid UTF-8") from None
    rule, errors = parse_sigma(text, default_title="Untitled")
    if rule is None:
        raise ValueError("; ".join(errors))
    chosen = _clean_techniques(techniques) if techniques is not None else techniques_from_tags(rule)
    if not chosen:
        raise ValueError("pick at least one technique (the rule has no attack.tNNNN tag)")
    if rule_id is None:
        rule_id = str(rule["id"]) if rule.get("id") is not None else text_rule_id(text)
    elif not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError("rule_id must be a non-empty string")
    return data, chosen, rule_id


_MISSING = object()


class _View:
    """The index and the file names of one my-sigma folder, kept in memory (a batch keeps one for its whole
    run instead of re-reading the folder for every rule)."""

    def __init__(self, dirpath: Path, index: dict):
        self.dir, self.index = Path(dirpath), index
        self.on_disk = {p.name.lower() for p in self.dir.glob("*.yml")}
        self.claimed = {_entry_file(k, v).lower() for k, v in index.items()}
        self.used = self.claimed | self.on_disk

    def taken(self, sid):  # stored as an index entry, or an orphan file sitting where it would go
        f = _default_file(sid).lower()
        return sid in self.index or (f in self.on_disk and f not in self.claimed)


def _put(view: _View, data: bytes, chosen: list[str], rule_id: str, *, author, on_duplicate, created):
    """Write the rule file and update the view's index (not the index file). Returns (result, undo) where undo
    puts the view back and removes the file if it was new."""
    index, dirpath = view.index, view.dir
    replaced = False
    if view.taken(rule_id):
        if on_duplicate == "error":
            raise DuplicateError(f"rule {rule_id} is already stored")
        if on_duplicate == "keep_both":
            n = 2
            while view.taken(f"{rule_id}-{n}"):
                n += 1
            rule_id = f"{rule_id}-{n}"
        else:
            replaced = True
    old = index.get(rule_id) if isinstance(index.get(rule_id), dict) else {}
    if rule_id in index:
        fname = _entry_file(rule_id, index[rule_id])
    else:
        fname = _default_file(rule_id)
        n = 1
        while fname.lower() in view.used and not (replaced and fname.lower() in view.on_disk
                                                  and fname.lower() not in view.claimed):
            n += 1
            fname = f"{_file_stem(rule_id)}-{n}.yml"
    stamp = datetime.now(timezone.utc)
    prev = _parse_stamp(old.get("modified"))
    if prev != _OLDEST and prev >= stamp:  # clock behind a stored stamp: still sort newest
        stamp = prev + timedelta(microseconds=1)
    entry = {"techniques": chosen,
             "created": _stamp_text(old.get("created")) or (created if isinstance(created, str) and created
                                                            else None) or _now(),
             "modified": _fmt(stamp),
             "author": author if author is not None else (old.get("author") if replaced else None)
             or _current_user()}
    if fname != _default_file(rule_id):
        entry["file"] = fname
    existed = (dirpath / fname).exists()
    was = index.get(rule_id, _MISSING)
    fl = fname.lower()
    had = (fl in view.claimed, fl in view.used, fl in view.on_disk)
    _atomic_write_bytes(dirpath / fname, data)
    index[rule_id] = entry
    view.claimed.add(fl)
    view.used.add(fl)
    view.on_disk.add(fl)

    def undo():
        if was is _MISSING:
            index.pop(rule_id, None)
        else:
            index[rule_id] = was
        for coll, h in zip((view.claimed, view.used, view.on_disk), had):
            if not h:
                coll.discard(fl)
        if not existed:  # a new rule must not be left as an orphan file
            try:
                (dirpath / fname).unlink()
            except OSError:
                pass
    return {"rule_id": rule_id, "techniques": chosen, "replaced": replaced}, undo


def _save_sigma(dirpath: Path, text: str, techniques: list[str] | None, *, rule_id: str | None = None,
               author: str | None = None, on_duplicate: str = "error", created: str | None = None) -> dict:
    """Store a Sigma rule exactly as given. `techniques`, when given, is the authoritative list (a tag
    technique left out is removed); when None the rule's attack.tNNNN tags are used. At least one is required. The storage id is `rule_id` when given (an edit of that stored rule, or an
    import key), else the rule's own `id`, else its sha256: id. When that id is already stored,
    on_duplicate decides: error (DuplicateError), replace (keeps `created`, new `modified`), or keep_both
    (stored as <id>-2, <id>-3 ...). `author` left out keeps the stored author on replace, else the
    current user. Raises ValueError (nothing written) for an invalid rule, no technique, or a corrupt
    index (fix or remove index.yaml first). Returns {rule_id, techniques, replaced}."""
    data, chosen, rule_id = _prepare(text, techniques, rule_id, on_duplicate)
    dirpath = Path(dirpath)
    index, index_err = _read_index(dirpath)
    if index_err:
        raise ValueError(index_err.split(";")[0] + "; fix or remove it first")
    dirpath.mkdir(parents=True, exist_ok=True)
    view = _View(dirpath, index)
    res, undo = _put(view, data, chosen, rule_id, author=author, on_duplicate=on_duplicate, created=created)
    try:
        _write_index(dirpath, index)
    except Exception:
        undo()
        raise
    return res


class SigmaBatch:
    """Many saves in one pass: `with SigmaBatch(dir) as b: b.save(...); b.flush()`.

    Same rules as save_sigma (duplicates, keep_both ids, orphan file names, technique lists), but the folder and
    index are read once and the index is written by flush() instead of after every rule. Each rule file is still
    written atomically, before the index. The lock is held for the whole batch. A rule saved since the last
    flush is only in the index file once flush() returns; if flush() raises, those rules are rolled back (new
    files removed) and the error is re-raised. Leaving the block flushes (swallowing a flush error only when
    the block is already raising)."""

    def __init__(self, dirpath: Path):
        self.dir = Path(dirpath)
        self._view = None
        self._undo: list = []

    def __enter__(self):
        _LOCK.acquire()
        try:
            index, self._index_err = _read_index(self.dir, fast=True)
            self.dir.mkdir(parents=True, exist_ok=True)
            self._view = _View(self.dir, index)
        except BaseException:
            _LOCK.release()
            raise
        return self

    def save(self, text, techniques, *, rule_id=None, author=None, on_duplicate="error", created=None) -> dict:
        if self._index_err:
            raise ValueError(self._index_err.split(";")[0] + "; fix or remove it first")
        data, chosen, rid = _prepare(text, techniques, rule_id, on_duplicate)
        res, undo = _put(self._view, data, chosen, rid, author=author, on_duplicate=on_duplicate, created=created)
        self._undo.append(undo)
        return res

    @property
    def pending(self) -> int:
        return len(self._undo)

    def flush(self) -> None:
        if not self._undo:
            return
        try:
            _write_index(self.dir, self._view.index, fast=True)
        except BaseException:
            for undo in reversed(self._undo):
                undo()
            self._undo = []
            raise
        self._undo = []

    def __exit__(self, *exc):
        try:
            try:
                self.flush()
            except Exception:
                if exc[0] is None:
                    raise
        finally:
            _LOCK.release()
        return False


def save_sigma(dirpath: Path, text: str, techniques: list[str] | None, **kw) -> dict:
    with _LOCK:
        return _save_sigma(dirpath, text, techniques, **kw)


save_sigma.__doc__ = _save_sigma.__doc__


def delete_sigma(dirpath: Path, rule_id: str) -> bool:
    with _LOCK:
        return _delete_sigma(dirpath, rule_id)


def _delete_sigma(dirpath: Path, rule_id: str) -> bool:
    """True if a rule was removed (file, then its index entry). Never touches other files."""
    dirpath = Path(dirpath)
    index, index_err = _read_index(dirpath)
    entry = index.get(rule_id)
    fname = _entry_file(rule_id, entry) if rule_id in index else _default_file(rule_id)
    path = dirpath / fname
    found = False
    if path.is_file() and (rule_id in index or not any(_entry_file(k, v) == fname for k, v in index.items())):
        path.unlink()
        found = True
    if rule_id in index and not index_err:
        del index[rule_id]
        _write_index(dirpath, index)
        found = True
    return found


# ---------------------------------------------------------------- sharing

def import_sigma(dirpath: Path, entries, on_duplicate: str, result: dict) -> None:
    """Import `sigma:` entries of a shared file. on_duplicate: skip | replace | keep_both. Updates
    result["sigma_imported"], result["sigma_duplicates"] (storage ids already stored) and result["errors"]."""
    with _LOCK:
        _import_sigma(dirpath, entries, on_duplicate, result)


def _import_sigma(dirpath, entries, on_duplicate, result) -> None:
    if entries is None:
        return
    if not isinstance(entries, list):
        result["errors"].append("sigma: expected a list")
        return
    for i, e in enumerate(entries, 1):
        rid = e.get("rule_id") if isinstance(e, dict) else None
        label = rid if isinstance(rid, str) and rid else f"#{i}"
        try:
            if not isinstance(e, dict) or not isinstance(e.get("text"), str):
                raise ValueError("expected rule_id and text")
            if rid is not None and (not isinstance(rid, str) or len(rid) > 128
                                    or re.search(r"[\x00-\x1f\x7f/\\]", rid)):
                label = f"#{i}"
                raise ValueError("bad rule_id (max 128 characters, no path separators or control characters)")
            args = dict(rule_id=rid if isinstance(rid, str) and rid.strip() else None,
                        author=e["author"] if isinstance(e.get("author"), str) else None,
                        created=_stamp_text(e.get("created")))
            techs = e.get("techniques")
            if techs is not None and not isinstance(techs, list):
                raise ValueError("techniques must be a list")
            try:
                save_sigma(dirpath, e["text"], techs, **args)
            except DuplicateError:
                result["sigma_duplicates"].append(label)
                if on_duplicate == "skip":
                    continue
                save_sigma(dirpath, e["text"], techs, on_duplicate=on_duplicate, **args)
        except (ValueError, OSError) as exc:
            result["errors"].append(f"sigma {label}: {exc}")
            continue
        result["sigma_imported"] += 1
