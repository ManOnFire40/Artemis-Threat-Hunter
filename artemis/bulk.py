"""Bulk import: spreadsheet, folder, pasted text and Artemis files -> a preview -> My hunts / My Sigma / My YARA.

Every source is parsed into the same ParseResult. Parsing never writes and never raises; `apply` is the only
writer and goes through save_hunt / save_sigma / save_yara.

    ParseResult = {"items": [Item], "ignored": {"columns": [str], "files": int}, "error": str | None,
                   "warnings": [str]}
    Item = {
      "key":            unique within one parse ("i1", "i2", ...); the UI's choices are keyed by it
      "kind":           "hunt" | "sigma" | "yara"
      "techniques":     [technique id]      (hunt: one; Sigma/YARA: every technique it will be filed under)
      "platform":       target id for a one-platform hunt, else None   (see "platforms")
      "platforms":      [target id]         (hunts; [] otherwise)
      "title":          hunt title / Sigma title / YARA rule name
      "payload":        hunt: the dict save_hunt takes ({mode, technique_id, title, raw_queries, ...});
                        sigma: {"text", "rule_id", "author"}; yara: {"name", "text", "own_text"}
      "status":         "ready" | "duplicate" | "rejected"
      "reason":         why (rejected / duplicate) or a note (ready); None otherwise
      "duplicate_of":   key of the earlier item, "stored:<id or rule name>" or "sigmahq:<rule id>"; else None
      "choices":        [] unless duplicate: ["skip", "replace", "keep_both"] (hunt, Sigma), ["skip", "keep_both"]
                        (Sigma already bundled from SigmaHQ; keep_both = import it anyway), ["skip", "replace"] (YARA)
      "default_choice": "skip" for a duplicate, else None
      "needs_technique": True for a rejected Sigma/YARA item that only lacks a technique: set "techniques"
                        in the item you send back to apply and it is imported
      "origin":         where it came from ("row 5", "sub/a.yml", "marker at line 12", "file.yaml hunts #2")
    }
"""
from __future__ import annotations

import csv
import io
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis.myhunts import (TECH_ID, _read_yara_file, _yara_path, load_my_hunts, save_hunt, save_yara)
from artemis.mysigma import DuplicateError, SigmaBatch, _atomic_write_bytes, load_my_sigma
from artemis.sigma_rules import parse_sigma, resolve_techniques, techniques_from_tags, text_rule_id
from artemis.yara import load_keyword_map, map_rule, parse_yara, validate_structure, compile_check

CAP = 5000
REQUIRED = ("technique_id", "platform", "title", "query")
OPTIONAL = ("description", "false_positives", "author")
TEMPLATE_ROWS = [
    ["T1059.001", "kata_7_1", "Encoded PowerShell",
     'CommandLine ILIKE "%powershell%" AND CommandLine ILIKE "% -enc%"',
     "PowerShell started with an encoded command", "Admin scripts that use -EncodedCommand", "your name"],
    ["T1059.001", "splunk_spl", "Encoded PowerShell",
     'index=* EventCode=1 Image="*\\\\powershell.exe" CommandLine="* -enc*"', "", "", ""],
]
_RULE_EXT = (".yml", ".yaml", ".yar", ".yara")
_csv_lock = threading.Lock()


# ---------------------------------------------------------------- context

@dataclass
class Context:
    """What parsing and applying check against. Build with Context.load()."""
    targets: dict[str, str]                      # target id -> display label
    catalog_ids: set[str] | None                 # None = accept any well-formed technique id
    vocabulary: set[str]
    event_kinds: set[str]
    keyword_map: dict[str, list[str]] = field(default_factory=dict)
    bundled_sigma: set[str] = field(default_factory=set)   # SigmaHQ rule ids already in the app
    data_dir: Path | None = None

    @property
    def dirs(self) -> dict[str, Path]:
        base = Path(self.data_dir) if self.data_dir is not None else Path("")
        return {"hunts": base / "my-hunts", "sigma": base / "my-sigma", "yara": base / "my-yara"}

    @classmethod
    def load(cls, content_dir=None, *, override=None, data_dir=None, catalog_ids="auto") -> "Context":
        """Targets from load_versions (with `override`), vocabulary, the YARA keyword map and the bundled SigmaHQ
        ids. `catalog_ids`: a set to validate technique ids against; "auto" = the catalog as the app builds it
        (attack_catalog.json, else the fallback list of curated + bundled techniques); None = no check.
        Creates nothing on disk."""
        from artemis.bundle import override_dir, resource_path
        from artemis.catalog import load_catalog
        from artemis.library import load_techniques
        from artemis.sigma_bundle import load_bundle, load_bundle_rules
        from artemis.versions import load_versions, load_vocabulary
        if content_dir is None:
            content_dir, override = resource_path("content"), override_dir() if override is None else override
        content = Path(content_dir)
        vocabulary, kinds = load_vocabulary(content)
        from artemis.siem import PROFILE_DIR
        profiles = Path(data_dir) / PROFILE_DIR if data_dir is not None else None
        targets = {v.id: v.label for v in load_versions(content, override, profiles=profiles)}
        kmap_path = content / "yara_attack_map.yaml"
        kmap = load_keyword_map(kmap_path) if kmap_path.is_file() else {}
        bundle = content / "sigma_bundle.json"
        bundled = {r.rule_id for r in load_bundle_rules(bundle)}
        if catalog_ids == "auto":
            dirs = [content / "techniques"]
            if override is not None and (Path(override) / "techniques").is_dir():
                dirs.append(Path(override) / "techniques")
            curated, _ = load_techniques(dirs, vocabulary, kinds)
            catalog_ids = {c["id"] for c in load_catalog(content, curated, load_bundle(bundle))[0]}
        return cls(targets, set(catalog_ids) if catalog_ids is not None else None, vocabulary, kinds, kmap,
                   bundled, Path(data_dir) if data_dir is not None else None)


def _ctx(ctx):
    return ctx if ctx is not None else Context.load()


# ---------------------------------------------------------------- result helpers

def _result(items=None, columns=None, files=0, error=None, warnings=None) -> dict:
    return {"items": items or [], "ignored": {"columns": columns or [], "files": files}, "error": error,
            "warnings": list(warnings or [])}


def _fail(e: Exception) -> dict:
    return _result(error=f"{type(e).__name__}: {e}" if str(e) else type(e).__name__)


def _cap_error(what: str, n: int, noun: str, hint: str) -> str:
    return f"{what} has {n} {noun}; import at most {CAP:,} at a time ({hint})"


def _norm_title(t: str) -> str:
    return t.strip().casefold()


def _item(kind, techniques, title, payload, *, status="ready", reason=None, platforms=None, origin=None,
          needs_technique=False) -> dict:
    platforms = list(platforms or [])
    return {"key": "", "kind": kind, "techniques": list(techniques), "platform": platforms[0] if len(platforms) == 1 else None,
            "platforms": platforms, "title": title, "payload": payload, "status": status, "reason": reason,
            "duplicate_of": None, "choices": [], "default_choice": None, "needs_technique": needs_technique,
            "origin": origin}


def _rejected(kind, title, reason, *, origin=None, techniques=(), payload=None, needs_technique=False) -> dict:
    return _item(kind, techniques, title, payload if payload is not None else {}, status="rejected", reason=reason,
                 origin=origin, needs_technique=needs_technique)


def _strict_technique(raw, ctx: Context) -> tuple[str | None, str | None]:
    """(id, None) or (None, reason) for a technique id given explicitly (spreadsheet cell, marker, file entry)."""
    s = raw.strip() if isinstance(raw, str) else ""
    if not s:
        return None, "technique_id is empty"
    u = s.upper()
    if not TECH_ID.fullmatch(u) or (ctx.catalog_ids is not None and u not in ctx.catalog_ids):
        return None, f"unknown technique id '{s}'"
    return u, None


def _resolve_target(raw, ctx: Context) -> str | None:
    s = raw.strip() if isinstance(raw, str) else ""
    if not s:
        return None
    low = s.casefold()
    for tid in ctx.targets:
        if tid.casefold() == low:
            return tid
    for tid, label in ctx.targets.items():
        if str(label).casefold() == low:
            return tid
    return None


# ---------------------------------------------------------------- hunt rows (spreadsheet and paste)

def _hunt_items(rows: list[dict], ctx: Context) -> list[tuple[dict, tuple]]:
    """rows: {technique_id, platform, title, query, description, false_positives, author, origin} in order.
    Rows of one technique + title (trimmed, case-insensitive) with different platforms become one hunt; a row whose
    platform that hunt already has starts a new (duplicate) hunt. Returns [(item, duplicate key)]."""
    out: list[tuple[dict, tuple]] = []
    open_hunt: dict[tuple, dict] = {}
    for row in rows:
        origin = row.get("origin")
        tid, why = _strict_technique(row.get("technique_id"), ctx)
        title = (row.get("title") or "").strip()
        platform = None
        if why is None:
            if not (row.get("platform") or "").strip():
                why = "platform is empty"
            else:
                platform = _resolve_target(row["platform"], ctx)
                if platform is None:
                    why = f"unknown platform '{row['platform'].strip()}'"
        if why is None and not title:
            why = "title is empty"
        if why is None and re.search(r"[\r\n]", title):
            why = "title must be a single line"
        query = row.get("query") or ""
        if why is None and not query.strip():
            why = "empty query"
        if why is not None:
            out.append((_rejected("hunt", title, why, origin=origin, techniques=[tid] if tid else []), ()))
            continue
        key = (tid, _norm_title(title))
        cur = open_hunt.get(key)
        if cur is not None and platform not in cur["payload"]["raw_queries"]:
            cur["payload"]["raw_queries"][platform] = query
            cur["platforms"].append(platform)
            cur["platform"] = None
            for k in ("description", "false_positives", "author"):
                if not cur["payload"][k] and (row.get(k) or "").strip():
                    cur["payload"][k] = row[k] if k != "author" else row[k].strip()
            cur["origin"] = f"{cur['origin']}, {origin}" if origin else cur["origin"]
            continue
        hunt = {"mode": "raw", "technique_id": tid, "title": title, "raw_queries": {platform: query},
                "description": row.get("description") or "", "false_positives": row.get("false_positives") or "",
                "author": (row.get("author") or "").strip() or None}
        item = _item("hunt", [tid], title, hunt, platforms=[platform], origin=origin)
        open_hunt[key] = item
        out.append((item, key))
    return out


# ---------------------------------------------------------------- Sigma and YARA candidates

def _sigma_key(rule: dict, text: str) -> str:
    return str(rule["id"]) if rule.get("id") is not None else text_rule_id(text)


def _unknown_ids(ids: list[str], ctx: Context) -> list[str]:
    return [t for t in ids if not resolve_techniques([t], ctx.catalog_ids)]


def _sigma_item(text: str, ctx: Context, *, origin=None, explicit=(), author=None, entry_techniques=None,
                parsed=None) -> tuple[dict, tuple]:
    """One Sigma rule text -> (item, duplicate key). `explicit`: technique ids given beside the text (marker,
    file entry), validated strictly; the rule's attack.tNNNN tags are added and resolved leniently (a
    sub-technique missing from the catalog files under its parent). `entry_techniques`: an authoritative list
    (Artemis file) used instead of the tags when non-empty."""
    rule, errors = parsed if parsed is not None else parse_sigma(text, "Untitled")
    if rule is None:
        return _rejected("sigma", origin or "", "invalid Sigma rule: " + "; ".join(errors), origin=origin), ()
    title = str(rule["title"])
    key = _sigma_key(rule, text)
    payload = {"text": text, "rule_id": key, "author": author}
    techs: list[str] = []
    for t in explicit:
        u, why = _strict_technique(t, ctx)
        if u is None:
            return _rejected("sigma", title, why, origin=origin, payload=payload), ()
        if u not in techs:
            techs.append(u)
    notes = []
    tag_ids = [str(t).strip().upper() for t in entry_techniques] if entry_techniques else techniques_from_tags(rule)
    for t in tag_ids:
        got = resolve_techniques([t], ctx.catalog_ids)
        if got:
            techs += [g for g in got if g not in techs]
        else:
            notes.append(f"unknown technique id '{t}'")
    if not techs:
        if notes:
            return _rejected("sigma", title, notes[0], origin=origin, payload=payload), ()
        return _rejected("sigma", title, "no technique — assign", origin=origin, payload=payload,
                         needs_technique=True), ()
    return _item("sigma", techs, title, payload, reason="; ".join(notes) + (" (ignored)" if notes else "") or None,
                 origin=origin), ("sigma", key)


def _yara_items(text: str, ctx: Context, *, origin=None, explicit=(), use_meta=True) -> list[tuple[dict, tuple]]:
    """One YARA text -> one item per rule. Technique ids: `explicit` (strict) plus, with `use_meta`, the rule's
    ATT&CK meta ids / keyword map (resolved leniently)."""
    try:
        rules, errors = parse_yara(text, "mine")
    except Exception as e:  # parse_yara is defensive already
        rules, errors = [], [f"mine: {e}"]
    if errors or not rules:
        why = errors[0].removeprefix("mine: ") if errors else "no YARA rule found"
        return [(_rejected("yara", origin or "", f"YARA parse error: {why}" if errors else why, origin=origin), ())]
    explicit_ids: list[str] = []
    for t in explicit:
        u, why = _strict_technique(t, ctx)
        if u is None:
            return [(_rejected("yara", r.name, why, origin=origin), ()) for r in rules]
        if u not in explicit_ids:
            explicit_ids.append(u)
    out = []
    for r in rules:
        payload = {"name": r.name, "text": r.text, "own_text": r.own_text}
        problem = validate_structure(r) or (None if r.standalone else
                                            f"rule {r.name} refers to {', '.join(r.unresolved)}, which is not defined")
        if problem is None:
            compile_check([r])
            if r.compiled_ok is False:
                problem = f"rule {r.name} does not compile"
        if problem:
            out.append((_rejected("yara", r.name, problem, origin=origin, payload=payload), ()))
            continue
        techs = list(explicit_ids)
        notes = []
        if use_meta:
            map_rule(r, ctx.keyword_map, None)
            raw_ids = list(r.techniques)
            map_rule(r, ctx.keyword_map, ctx.catalog_ids)
            techs += [t for t in r.techniques if t not in techs]
            notes = [f"unknown technique id '{t}'" for t in _unknown_ids(raw_ids, ctx)]
        if not techs:
            if notes:
                out.append((_rejected("yara", r.name, notes[0], origin=origin, payload=payload), ()))
            else:
                out.append((_rejected("yara", r.name, "no technique — assign", origin=origin, payload=payload,
                                      needs_technique=True), ()))
            continue
        out.append((_item("yara", techs, r.name, payload, origin=origin,
                          reason=("; ".join(notes) + " (ignored)") if notes else None), ("yara", r.name)))
    return out


# ---------------------------------------------------------------- stored state

def _hunt_index(hunts_dir, ctx: Context) -> dict[tuple, str]:
    """(technique id, normalised title) -> hunt_id of the stored (one-winner) hunts."""
    out: dict[tuple, str] = {}
    try:
        techs, _ = load_my_hunts(Path(hunts_dir), ctx.vocabulary, ctx.event_kinds)
    except Exception:
        return out
    for t in techs:
        for d in t.detections:
            if getattr(d, "hunt_id", None):
                out.setdefault((t.id, _norm_title(d.title)), d.hunt_id)
    return out


def _sigma_index(sigma_dir) -> dict[str, str]:
    """Rule key (its id, else the text hash) and storage id -> storage id."""
    out: dict[str, str] = {}
    try:
        rules, _ = load_my_sigma(Path(sigma_dir))
    except Exception:
        return out
    for r in rules:
        out.setdefault(r.rule_id, r.rule_id)
        rule, _ = parse_sigma(r.text, "Untitled")
        if rule is not None:
            out.setdefault(_sigma_key(rule, r.text), r.rule_id)
    return out


def _yara_index(yara_dir) -> dict[str, dict[str, str]]:
    """rule name -> {technique id: own_text} over my-yara."""
    out: dict[str, dict[str, str]] = {}
    d = Path(yara_dir)
    for p in sorted(d.glob("*.yar")) if d.is_dir() else []:
        if not TECH_ID.fullmatch(p.stem):
            continue
        try:
            for r in _read_yara_file(p):
                out.setdefault(r.name, {})[p.stem] = r.own_text
        except Exception:
            continue
    return out


def _mark_duplicate(item, of, reason, choices):
    item.update(status="duplicate", duplicate_of=of, reason=reason, choices=list(choices), default_choice="skip")


def _annotate(entries: list[tuple[dict, tuple]], ctx: Context) -> list[dict]:
    """Number the items, flag duplicates (stored and earlier in the import), merge identical YARA rules."""
    dirs = ctx.dirs
    stored = {"hunt": _hunt_index(dirs["hunts"], ctx) if ctx.data_dir else {},
              "sigma": _sigma_index(dirs["sigma"]) if ctx.data_dir else {},
              "yara": _yara_index(dirs["yara"]) if ctx.data_dir else {}}
    seen: dict[tuple, dict] = {}
    items = []
    for n, (item, dk) in enumerate(entries, 1):
        item["key"] = f"i{n}"
        if item["status"] != "ready" or not dk:
            items.append(item)
            continue
        kind = item["kind"]
        if kind == "hunt":
            sk = ("hunt", dk)
            if dk in stored["hunt"]:
                _mark_duplicate(item, f"stored:{stored['hunt'][dk]}",
                                f"already in My hunts: {dk[0]} \"{item['title']}\"", ("skip", "replace", "keep_both"))
            elif sk in seen:
                _mark_duplicate(item, seen[sk]["key"], f"same technique and title as {seen[sk]['origin'] or seen[sk]['key']}",
                                ("skip", "replace", "keep_both"))
        elif kind == "sigma":
            sk = dk
            if dk[1] in stored["sigma"]:
                _mark_duplicate(item, f"stored:{stored['sigma'][dk[1]]}", f"already in My Sigma ({stored['sigma'][dk[1]]})",
                                ("skip", "replace", "keep_both"))
            elif sk in seen:
                _mark_duplicate(item, seen[sk]["key"], f"same rule as {seen[sk]['origin'] or seen[sk]['key']}",
                                ("skip", "replace", "keep_both"))
            elif dk[1] in ctx.bundled_sigma:
                _mark_duplicate(item, f"sigmahq:{dk[1]}", "already bundled from SigmaHQ", ("skip", "keep_both"))
        else:  # yara
            sk = dk
            name, own = dk[1], item["payload"]["own_text"]
            if sk in seen:
                first = seen[sk]
                if first["payload"]["own_text"] == own:  # Ruling P1: the same rule under several techniques is one rule
                    first["techniques"] += [t for t in item["techniques"] if t not in first["techniques"]]
                    if item["origin"] and item["origin"] != first["origin"]:
                        first["origin"] = f"{first['origin']}, {item['origin']}" if first["origin"] else item["origin"]
                    continue
                _mark_duplicate(item, first["key"], f"rule name {name} already used by {first['origin'] or first['key']} "
                                "with different text", ("skip", "replace"))
            elif name in stored["yara"]:
                have = stored["yara"][name]
                if any(t != own for t in have.values()):
                    _mark_duplicate(item, f"stored:{name}", f"rule name {name} is already stored with different text",
                                    ("skip", "replace"))
        if item["status"] == "ready" and sk not in seen:
            seen[sk] = item
        elif item["status"] == "duplicate" and sk not in seen:
            seen[sk] = item
        items.append(item)
    # an identical stored YARA rule under every incoming technique has nothing to add
    for it in items:
        if it["kind"] == "yara" and it["status"] == "ready":
            have = stored["yara"].get(it["title"])
            if have and all(have.get(t) == it["payload"]["own_text"] for t in it["techniques"]):
                _mark_duplicate(it, f"stored:{it['title']}", f"rule {it['title']} is already stored (same text)",
                                ("skip", "replace"))
    return items


def _finish(entries, ignored_columns=None, ignored_files=0, *, ctx: Context, what="File") -> dict:
    if len(entries) > CAP:
        return _result(error=_cap_error(what, len(entries), "items", "split it"), columns=ignored_columns,
                       files=ignored_files)
    return _result(_annotate(entries, ctx), ignored_columns, ignored_files)


# ---------------------------------------------------------------- spreadsheet

def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return str(v).upper()
    if isinstance(v, datetime):
        return v.isoformat(sep=" ")
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _rows_result(rows, ctx: Context) -> dict:
    """rows: iterable of lists of cell text, header first. Row numbers in `origin` count from the header = 1."""
    header = None
    data: list[tuple[int, list[str]]] = []
    total = 0
    for n, row in enumerate(rows, 1):
        if not any(c.strip() for c in row):
            continue
        if header is None:
            header = [c.strip() for c in row]
            continue
        total += 1
        if total <= CAP:
            data.append((n, row))
    if header is None:
        return _result(error="the file has no header row (expected: " + ", ".join(REQUIRED) + ")")
    lowered = [h.lower() for h in header]
    index: dict[str, int] = {}
    for i, h in enumerate(lowered):
        index.setdefault(h, i)
    missing = [c for c in REQUIRED if c not in index]
    if missing:
        return _result(error=f"missing required column(s): {', '.join(missing)} (found: "
                       f"{', '.join(h for h in header if h) or 'none'})")
    known = set(REQUIRED) | set(OPTIONAL)
    columns = list(dict.fromkeys(h for h, low in zip(header, lowered) if h and low not in known))
    if total > CAP:
        return _result(error=_cap_error("File", total, "rows", "split the file"), columns=columns)
    prepared = []
    for n, row in data:
        rec = {c: (row[index[c]] if index[c] < len(row) else "") for c in (*REQUIRED, *OPTIONAL) if c in index}
        rec["origin"] = f"row {n}"
        prepared.append(rec)
    return _finish(_hunt_items(prepared, ctx), columns, ctx=ctx, what="File")


def _delimiter(text: str) -> str:
    sample = text[:65536]
    first = next((ln for ln in sample.splitlines() if ln.strip()), "")
    candidates = []
    try:
        candidates.append(csv.Sniffer().sniff(sample, delimiters=",;\t").delimiter)
    except csv.Error:
        pass
    candidates += [d for d in (",", ";", "\t") if d not in candidates]
    wanted = set(REQUIRED) | set(OPTIONAL)
    for d in candidates:  # the header must look like ours; the Sniffer alone is fooled by quoted queries
        if any(c.strip().lower() in wanted for c in first.split(d)):
            return d
    return ","


def parse_csv(path, *, ctx: Context | None = None) -> dict:
    """A .csv of hunts (UTF-8 with or without BOM; delimiter , ; or TAB). Never raises, never writes."""
    try:
        ctx = _ctx(ctx)
        warnings = []
        try:
            raw = Path(path).read_bytes()
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:  # Excel's plain "CSV (Comma delimited)" is Windows-1252
                try:
                    text = raw.decode("cp1252")
                except UnicodeDecodeError:
                    return _result(error="the file is neither UTF-8 nor Windows-1252 text "
                                         "(in Excel use Save As > CSV UTF-8)")
                warnings.append("read as Windows-1252 (not UTF-8) — check non-English characters")
        except OSError as e:
            return _result(error=f"cannot read {Path(path).name}: {e.strerror or type(e).__name__}")
        with _csv_lock:
            old = csv.field_size_limit(1 << 28)
            try:
                rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=_delimiter(text)))
            finally:
                csv.field_size_limit(old)
        res = _rows_result(rows, ctx)
        res["warnings"] += warnings
        return res
    except Exception as e:
        return _fail(e)


def parse_xlsx(path, *, ctx: Context | None = None) -> dict:
    """An .xlsx of hunts: the sheet named `hunts` if there is one, else the first. Formula cells are read as
    their cached value. Never raises, never writes."""
    try:
        ctx = _ctx(ctx)
        from openpyxl import load_workbook
        try:
            wb = load_workbook(str(path), read_only=True, data_only=True)
        except Exception as e:
            return _result(error=f"cannot open {Path(path).name} as an Excel workbook: {e}")
        try:
            ws = next((s for s in wb.worksheets if s.title.strip().lower() == "hunts"), None) or wb.worksheets[0]
            rows = [[_cell(v) for v in r] for r in ws.iter_rows(values_only=True)]
        finally:
            wb.close()
        return _rows_result(rows, ctx)
    except Exception as e:
        return _fail(e)


def write_template(path, fmt: str) -> None:
    """artemis-hunts-template.csv / .xlsx: the header and two example rows (one KATA, one Splunk, same hunt)."""
    header = [*REQUIRED, *OPTIONAL]
    if fmt == "csv":
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\r\n").writerows([header, *TEMPLATE_ROWS])
        _atomic_write_bytes(Path(path), b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8"))
    elif fmt == "xlsx":
        from openpyxl import Workbook
        wb = Workbook()
        ws = wb.active
        ws.title = "hunts"
        ws.append(header)
        for r in TEMPLATE_ROWS:
            ws.append(r)
        tmp = Path(path).with_name(f".{Path(path).name}.tmp")
        try:
            wb.save(tmp)
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                tmp.unlink()
    else:
        raise ValueError("template format must be csv or xlsx")


# ---------------------------------------------------------------- folder

_RULEISH = re.compile(r"^(?:detection|logsource):", re.M)


def _walk(root: Path):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for f in sorted(files):
            yield Path(dirpath) / f


def parse_folder(path, *, ctx: Context | None = None) -> dict:
    """Scan a folder recursively for Sigma (.yml/.yaml) and YARA (.yar/.yara). Non-rule files are ignored and
    counted; broken rule files are rejected with the reason. Never raises, never writes."""
    try:
        ctx = _ctx(ctx)
        root = Path(path)
        if not root.is_dir():
            return _result(error=f"{root.name or str(root)} is not a folder")
        files = list(_walk(root))
        rule_files = [f for f in files if f.suffix.lower() in _RULE_EXT]
        if len(rule_files) > CAP:
            return _result(error=_cap_error("Folder", len(rule_files), "rule files", "pick a sub-folder"))
        entries: list[tuple[dict, tuple]] = []
        ignored = len(files) - len(rule_files)
        for f in rule_files:
            origin = f.relative_to(root).as_posix()
            try:
                text = f.read_bytes().decode("utf-8-sig")
            except UnicodeDecodeError:
                entries.append((_rejected("yara" if f.suffix.lower() in (".yar", ".yara") else "sigma", origin,
                                          "not valid UTF-8 text", origin=origin), ()))
                continue
            except OSError as e:
                entries.append((_rejected("sigma", origin, f"cannot read ({e.strerror or type(e).__name__})",
                                          origin=origin), ()))
                continue
            if f.suffix.lower() in (".yar", ".yara"):
                entries += _yara_items(text, ctx, origin=origin)
                continue
            parsed = _sigma_or_none(text)
            if parsed is None:
                ignored += 1
                continue
            item, dk = _sigma_item(text, ctx, origin=origin, parsed=parsed)
            if item["status"] == "rejected" and not item["title"]:
                item["title"] = origin
            entries.append((item, dk))
        return _finish(entries, None, ignored, ctx=ctx, what="Folder")
    except Exception as e:
        return _fail(e)


def _sigma_or_none(text: str):
    """(rule, errors) when the YAML looks like a Sigma rule (even a broken one); None for any other YAML."""
    try:
        data = yaml.safe_load(text)
    except Exception:
        return parse_sigma(text, "Untitled") if _RULEISH.search(text) else None
    if not isinstance(data, dict) or "detection" not in data:
        return None
    return parse_sigma(text, "Untitled")


# ---------------------------------------------------------------- paste

_MARKER = re.compile(r"^###[ \t]*(.*\|.*?)[ \t]*$")
_MARKER_HELP = ("expected ### <technique> | <platform> | <title>, ### <technique> | sigma or ### <technique> | yara")


def _trim_block(lines: list[str], keep_break: bool = False) -> str:
    """The text between two markers: leading and trailing blank lines are separators, and so is the last line
    break (kept for rule text, which is a file's worth of lines)."""
    while lines and not lines[0].strip():
        lines = lines[1:]
    while lines and not lines[-1].strip():
        lines = lines[:-1]
    if lines and not keep_break:
        lines = lines[:-1] + [lines[-1].rstrip("\r\n")]
    return "".join(lines)


def parse_paste(text, *, ctx: Context | None = None) -> dict:
    """Items separated by `### technique | platform | title` / `### technique | sigma` / `### technique | yara`.
    Never raises, never writes."""
    try:
        ctx = _ctx(ctx)
        if not isinstance(text, str):
            return _result(error="no text to parse")
        lines = text.splitlines(keepends=True)
        blocks: list[tuple[int, str | None, list[str]]] = [(1, None, [])]  # (line number, marker | None, body lines)
        for n, line in enumerate(lines, 1):
            m = _MARKER.match(line.rstrip("\r\n"))
            if m:
                blocks.append((n, m.group(1), []))
            else:
                blocks[-1][2].append(line)
        if len(blocks) - 1 > CAP:
            return _result(error=_cap_error("Paste", len(blocks) - 1, "items", "paste fewer at a time"))
        entries: list[tuple[dict, tuple]] = []
        rows: list[dict] = []   # consecutive hunt rows are merged together

        def flush():
            nonlocal rows
            entries.extend(_hunt_items(rows, ctx))
            rows = []

        for n, marker, body in blocks:
            origin = f"marker at line {n}" if marker is not None else "start of the paste"
            is_rule = marker is not None and marker.rsplit("|", 1)[-1].strip().lower() in ("sigma", "yara") \
                and marker.count("|") == 1
            content = _trim_block(body, keep_break=is_rule)
            if marker is None:
                if content.strip():
                    flush()
                    entries.append((_rejected("hunt", content.strip()[:40], "text before the first ### marker",
                                              origin=origin), ()))
                continue
            parts = [p.strip() for p in marker.split("|", 2)]
            kind = parts[1].lower() if len(parts) == 2 else None
            if len(parts) == 3:
                rows.append({"technique_id": parts[0], "platform": parts[1], "title": parts[2], "query": content,
                             "origin": origin})
            elif kind in ("sigma", "yara"):
                flush()
                if not content.strip():
                    entries.append((_rejected(kind, parts[0], f"empty {kind.upper() if kind == 'yara' else 'Sigma'} text",
                                              origin=origin), ()))
                elif kind == "sigma":
                    item, dk = _sigma_item(content, ctx, origin=origin, explicit=[parts[0]])
                    if item["title"] == origin:
                        item["title"] = f"{parts[0]} | sigma"
                    entries.append((item, dk))
                else:
                    entries += _yara_items(content, ctx, origin=origin, explicit=[parts[0]])
            else:
                flush()
                entries.append((_rejected("hunt", marker[:40], f"bad marker '### {marker}' ({_MARKER_HELP})",
                                          origin=origin), ()))
        flush()
        return _finish(entries, ctx=ctx, what="Paste")
    except Exception as e:
        return _fail(e)


# ---------------------------------------------------------------- Artemis files

def parse_artemis_files(paths, *, ctx: Context | None = None) -> dict:
    """One or more .artemis-hunts.yaml files merged into one preview (duplicates across files are flagged).
    Never raises, never writes."""
    try:
        ctx = _ctx(ctx)
        if isinstance(paths, (str, os.PathLike)):
            paths = [paths]
        paths = [Path(p) for p in paths or []]
        if not paths:
            return _result(error="no files chosen")
        from artemis.myhunts import FORMAT, _validate
        entries: list[tuple[dict, tuple]] = []
        for p in paths:
            try:
                doc = yaml.safe_load(p.read_bytes().decode("utf-8-sig"))
            except OSError as e:
                entries.append((_rejected("hunt", p.name, f"cannot read ({e.strerror or type(e).__name__})",
                                          origin=p.name), ()))
                continue
            except Exception as e:
                why = (str(e).splitlines() or [type(e).__name__])[0]
                entries.append((_rejected("hunt", p.name, f"not an {FORMAT} file ({why})", origin=p.name), ()))
                continue
            if not isinstance(doc, dict) or doc.get("format") != FORMAT:
                entries.append((_rejected("hunt", p.name, f"not an {FORMAT} file", origin=p.name), ()))
                continue
            for i, h in enumerate(doc.get("hunts") or [], 1) if isinstance(doc.get("hunts"), list) else []:
                origin = f"{p.name} hunts #{i}"
                entries.append(_artemis_hunt(h, origin, ctx, _validate))
            for i, e in enumerate(doc.get("yara") or [], 1) if isinstance(doc.get("yara"), list) else []:
                origin = f"{p.name} yara #{i}"
                if not isinstance(e, dict) or not isinstance(e.get("text"), str):
                    entries.append((_rejected("yara", origin, "expected technique_id and text", origin=origin), ()))
                    continue
                entries += _yara_items(e["text"], ctx, origin=origin, explicit=[e.get("technique_id")], use_meta=False)
            for i, e in enumerate(doc.get("sigma") or [], 1) if isinstance(doc.get("sigma"), list) else []:
                origin = f"{p.name} sigma #{i}"
                if not isinstance(e, dict) or not isinstance(e.get("text"), str):
                    entries.append((_rejected("sigma", origin, "expected rule_id and text", origin=origin), ()))
                    continue
                techs = e.get("techniques")
                if techs is not None and not (isinstance(techs, list) and all(isinstance(t, str) for t in techs)):
                    entries.append((_rejected("sigma", origin, "techniques must be a list", origin=origin), ()))
                    continue
                strict = []
                for t in techs or []:
                    u, why = _strict_technique(t, ctx)
                    if u is None:
                        strict = None
                        entries.append((_rejected("sigma", str(e.get("rule_id") or origin), why, origin=origin,
                                                  payload={"text": e["text"], "rule_id": None, "author": None}), ()))
                        break
                    strict.append(u)
                if strict is None:
                    continue
                author = e["author"] if isinstance(e.get("author"), str) and e["author"] else None
                item, dk = _sigma_item(e["text"], ctx, origin=origin, author=author, entry_techniques=strict or None)
                entries.append((item, dk))
        return _finish(entries, ctx=ctx, what="The chosen files")
    except Exception as e:
        return _fail(e)


def _artemis_hunt(h, origin, ctx: Context, validate) -> tuple[dict, tuple]:
    title = h.get("title") if isinstance(h, dict) and isinstance(h.get("title"), str) else origin
    if not isinstance(h, dict):
        return _rejected("hunt", origin, "hunt is not a mapping", origin=origin), ()
    tid, why = _strict_technique(h.get("technique_id"), ctx)
    if tid is None:
        return _rejected("hunt", title, why, origin=origin), ()
    if re.search(r"[\r\n]", title):
        return _rejected("hunt", title.splitlines()[0] if title.strip() else origin, "title must be a single line",
                         origin=origin, techniques=[tid]), ()
    clean = {k: v for k, v in h.items() if k not in ("hunt_id", "modified")}
    clean["technique_id"] = tid
    try:
        norm, _ = validate({**clean, "hunt_id": None}, ctx.vocabulary, ctx.event_kinds, set(ctx.targets))
    except Exception as e:
        return _rejected("hunt", title, str(e) or type(e).__name__, origin=origin, techniques=[tid]), ()
    clean["title"] = norm["title"]
    platforms = list(norm.get("raw_queries", {}))
    return _item("hunt", [tid], norm["title"], clean, platforms=platforms, origin=origin), (tid, _norm_title(norm["title"]))


# ---------------------------------------------------------------- apply

_CHOICES = ("skip", "replace", "keep_both")


def _label(it: dict) -> str:
    where = f" ({it['origin']})" if it.get("origin") else ""
    techs = ",".join(it.get("techniques") or []) or "-"
    plat = f" [{', '.join(it['platforms'])}]" if it.get("platforms") else ""
    return f"{it.get('kind', '?'):5} {techs}  \"{it.get('title', '')}\"{plat}{where}"


def _snapshot(paths):
    return {p: (p.read_bytes() if p.exists() else None) for p in paths}


def _restore(snap):
    for p, old in snap.items():
        if old is None:
            if p.exists():
                p.unlink()
        elif not p.exists() or p.read_bytes() != old:
            _atomic_write_bytes(p, old)


def _write_yara(ydir: Path, techs: list[str], text: str, replace: bool) -> None:
    """The text under every technique, all or nothing."""
    ydir.mkdir(parents=True, exist_ok=True)
    snap = _snapshot([_yara_path(ydir, t) for t in techs])
    try:
        for t in techs:
            save_yara(ydir, t, text, replace=replace)
    except Exception:
        _restore(snap)
        raise


_STOP_AFTER = 20      # consecutive failures
_FLUSH_EVERY = 100    # Sigma rules per index write


def _flush_sigma(state, outcomes, imported, errors) -> None:
    """Write the batch's index; if that fails, the rules waiting for it were not imported after all."""
    batch = state.get("batch")
    if batch is None or not batch.pending:
        state["pending"] = []
        return
    try:
        batch.flush()
    except Exception as e:
        why = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
        for o in state["pending"]:
            o.update(outcome="failed", reason=f"index could not be written ({why}); rule not imported")
            imported["sigma"] -= 1
            errors.append(f"{o['label']}: {o['reason']}")
    state["pending"] = []


def apply(items, choices, dirs, ctx: Context | None = None, progress=None) -> dict:
    """Write the chosen items. `choices`: {item key: "skip" | "replace" | "keep_both"} for duplicates (a duplicate
    with no choice is skipped). `dirs`: {"hunts": my-hunts dir, "sigma": my-sigma dir, "yara": my-yara dir}.
    Rejected items are not written, except a Sigma/YARA item that `needs_technique` and now has techniques.
    `progress(done, total, current_title)` is called after every item. Sigma rules are written through one
    SigmaBatch (index flushed every 100 rules and at the end). After 20 failures in a row the run stops.
    A report is always built, however the run ends (a KeyboardInterrupt is re-raised after that).
    Never raises otherwise. Returns {"imported": {"hunt", "sigma", "yara"}, "skipped": n, "rejected": n,
    "errors": [str], "outcomes": [{"key", "kind", "title", "outcome": imported|skipped|rejected|failed, "reason"}],
    "processed": n, "total": n, "stopped": str | None, "report": str}."""
    imported = {"hunt": 0, "sigma": 0, "yara": 0}
    outcomes: list[dict] = []
    errors: list[str] = []
    todo = items if isinstance(items, list) else []
    total, done, stopped, fatal = len(todo), 0, None, None
    state = {"hunt": None, "sigma": None, "yara": None, "batch": None, "pending": []}
    try:
        ctx = _ctx(ctx)
        dirs = {k: Path(v) for k, v in dirs.items()}
        choices = choices if isinstance(choices, dict) else {}
        streak, last = 0, ""
        for it in todo:
            if not isinstance(it, dict):
                out = {"key": None, "kind": "?", "title": "", "label": "?", "outcome": "failed",
                       "reason": "item is not a mapping"}
                errors.append("an import item was not a mapping; not imported")
            else:
                out = {"key": it.get("key"), "kind": it.get("kind"), "title": it.get("title", ""),
                       "label": _label(it)}
                try:
                    outcome, reason = _apply_one(it, choices.get(it.get("key")), dirs, ctx, state)
                except Exception as e:
                    outcome, reason = "failed", f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
                if outcome == "imported" and it.get("kind") in imported:
                    imported[it["kind"]] += 1
                    if it["kind"] == "sigma":
                        state["pending"].append(out)
                if outcome == "failed" and not any(e.startswith(out["label"]) for e in errors):
                    errors.append(f"{out['label']}: {reason}")
                out.update(outcome=outcome, reason=reason)
            outcomes.append(out)
            done += 1
            streak = streak + 1 if out["outcome"] == "failed" else 0
            last = out["reason"] if out["outcome"] == "failed" else last
            if state["batch"] is not None and state["batch"].pending >= _FLUSH_EVERY:
                _flush_sigma(state, outcomes, imported, errors)
            if progress is not None:
                try:
                    progress(done, total, str(out.get("title") or ""))
                except Exception:
                    pass
            if streak >= _STOP_AFTER:
                stopped = f"stopped after {done} of {total}: {last}"
                break
    except BaseException as e:  # the report below says how far it got
        fatal = e
        stopped = f"interrupted after {done} of {total}: {type(e).__name__}" + (f": {e}" if str(e) else "")
        errors.append(stopped)
    finally:
        batch = state.get("batch")
        if batch is not None:
            _flush_sigma(state, outcomes, imported, errors)
            try:
                batch.__exit__(None, None, None)
            except Exception as e:
                errors.append(f"my-sigma index: {e}")
    skipped = sum(o["outcome"] == "skipped" for o in outcomes)
    rejected = sum(o["outcome"] == "rejected" for o in outcomes)
    result = {"imported": imported, "skipped": skipped, "rejected": rejected, "errors": errors,
              "outcomes": [{k: o.get(k) for k in ("key", "kind", "title", "outcome", "reason")} for o in outcomes],
              "processed": done, "total": total, "stopped": stopped,
              "report": _report(imported, outcomes, errors, done, total, stopped)}
    if fatal is not None and not isinstance(fatal, Exception):
        raise fatal
    return result


def _apply_one(it: dict, choice, dirs, ctx: Context, state) -> tuple[str, str | None]:
    kind, status = it.get("kind"), it.get("status")
    if kind not in ("hunt", "sigma", "yara"):
        return "failed", f"unknown item kind {kind!r}"
    payload = it.get("payload")
    if not isinstance(payload, dict) or not payload:
        return "rejected" if status == "rejected" else "failed", it.get("reason") or "item has no content"
    if status == "rejected":
        if not (it.get("needs_technique") and it.get("techniques")):
            return "rejected", it.get("reason")
        techs = []
        for t in it["techniques"]:
            u, why = _strict_technique(t, ctx)
            if u is None:
                return "rejected", why
            techs.append(u)
        it = {**it, "techniques": techs}
    if choice not in _CHOICES:
        choice = None
    if kind == "hunt":
        return _apply_hunt(it, payload, choice, dirs, ctx, state)
    if kind == "sigma":
        return _apply_sigma(it, payload, choice, dirs, ctx, state)
    return _apply_yara(it, payload, choice, dirs, ctx, state)


def _apply_hunt(it, payload, choice, dirs, ctx, state):
    if state["hunt"] is None:
        state["hunt"] = _hunt_index(dirs["hunts"], ctx)
    index = state["hunt"]
    hunt = {**payload, "hunt_id": None, "modified": None}
    key = (str(hunt.get("technique_id", "")).strip().upper(), _norm_title(str(hunt.get("title") or "")))
    hunt["technique_id"] = key[0]
    note = None
    if key in index:
        if choice == "replace":
            hunt["hunt_id"] = index[key]
            note = "replaced the stored hunt"
        elif choice == "keep_both":
            n = 2
            base = str(hunt["title"]).strip()
            while (key[0], _norm_title(f"{base} ({n})")) in index:
                n += 1
            hunt["title"] = f"{base} ({n})"
            note = f"saved as \"{hunt['title']}\""
        else:
            return "skipped", "duplicate: already in My hunts" if choice is None else "duplicate: kept the stored hunt"
    saved = save_hunt(dirs["hunts"], hunt, vocabulary=ctx.vocabulary, event_kinds=ctx.event_kinds,
                      known_targets=set(ctx.targets))
    index[(saved["technique_id"], _norm_title(saved["title"]))] = saved["hunt_id"]
    return "imported", note


def _apply_sigma(it, payload, choice, dirs, ctx, state):
    text = payload.get("text")
    rule, _ = parse_sigma(text, "Untitled") if isinstance(text, str) else (None, None)
    bundled = rule is not None and rule.get("id") is not None and str(rule["id"]) in ctx.bundled_sigma
    if bundled and choice not in ("keep_both", "replace"):
        return "skipped", "already bundled from SigmaHQ"
    author = payload.get("author") if isinstance(payload.get("author"), str) and payload.get("author") else None
    if state["batch"] is None:
        batch = SigmaBatch(dirs["sigma"])
        batch.__enter__()
        state["batch"] = batch
    batch = state["batch"]
    techs = it.get("techniques") or []
    try:
        batch.save(text, techs, author=author, on_duplicate="error")
        return "imported", None
    except DuplicateError:
        if choice not in ("replace", "keep_both"):
            return "skipped", "duplicate: already in My Sigma" if choice is None else "duplicate: kept the stored rule"
    res = batch.save(text, techs, author=author, on_duplicate=choice)
    return "imported", ("replaced the stored rule" if res["replaced"] else f"stored as {res['rule_id']}")


def _apply_yara(it, payload, choice, dirs, ctx, state):
    if state["yara"] is None:
        state["yara"] = _yara_index(dirs["yara"])
    index = state["yara"]
    name, text, own = payload.get("name"), payload.get("text"), payload.get("own_text")
    techs = list(it.get("techniques") or [])
    have = index.get(name, {})
    replace, note = False, None
    if have and any(t != own for t in have.values()):  # same name, different text
        if choice != "replace":
            return "skipped", ("duplicate: the name is already stored with different text" if choice is None else
                               "duplicate: kept the stored rule (YARA names must be unique)")
        replace, note = True, "replaced the stored rule"
        techs += [t for t in have if t not in techs]
    elif have and all(t in have for t in techs):  # nothing new
        if choice != "replace":
            return "skipped", "duplicate: already stored (same text)"
    _write_yara(dirs["yara"], techs, text, replace)
    for t in techs:
        index.setdefault(name, {})[t] = own
    return "imported", note


def _report(imported, outcomes, errors, done, total, stopped) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    n_imp = sum(imported.values())
    by = {k: [o for o in outcomes if o["outcome"] == k] for k in ("imported", "skipped", "rejected", "failed")}
    lines = ["Artemis Threat Hunter - import report", stamp, f"Processed {done} of {total} items.",
             f"Imported {n_imp} (hunts {imported['hunt']}, Sigma {imported['sigma']}, YARA {imported['yara']}); "
             f"skipped {len(by['skipped'])}; rejected {len(by['rejected'])}; failed {len(by['failed'])}."]
    if stopped:
        lines.append(stopped[0].upper() + stopped[1:] + ". Items after that point were not tried.")
    lines.append("")
    for head, key in (("Imported", "imported"), ("Skipped", "skipped"), ("Rejected", "rejected"), ("Failed", "failed")):
        lines.append(f"{head} ({len(by[key])})")
        for o in by[key]:
            lines.append(f"  {o.get('label') or o['title']}" + (f" - {o['reason']}" if o.get("reason") else ""))
        lines.append("")
    for e in errors:
        if e != stopped and not any(e.startswith(o.get("label") or "\0") for o in by["failed"]):
            lines.append(f"Error: {e}")
    return "\n".join(lines).rstrip() + "\n"
