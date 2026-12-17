"""Import a local SigmaHQ rules folder; convert what Artemis can represent, report the rest."""
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from artemis.library import Detection, Technique, parse_detection_block

_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


@dataclass
class ImportReport:
    techniques: list[Technique] = field(default_factory=list)
    converted: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)


# Sigma products Artemis reads besides Windows, and the log categories it maps for them.
POSIX_PRODUCTS = {"linux": "linux", "macos": "macos"}
POSIX_CATEGORIES = ("process_creation", "file_event", "network_connection")


class _Skip(Exception):
    pass


def _check_values(value):
    items = value if isinstance(value, list) else [value]
    for v in items:
        if v is None or isinstance(v, bool):
            raise _Skip("null/boolean value unsupported")
        if v == "":
            raise _Skip("empty value")
        if isinstance(v, (dict, list)):
            raise _Skip("nested value unsupported")


_OP_MODS = ("contains", "startswith", "endswith")
_WILD = "wildcard value unsupported"


def _tokens(value: str):
    """Sigma value -> [(kind, char)], kind "wild" or "lit", per pySigma's SigmaString: a backslash escapes
    `*`, `?` and `\\` (each then literal, so `\\\\` is ONE backslash); before any other character, or at the
    end, the backslash is kept as typed."""
    chars, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\":
            nxt = value[i + 1] if i + 1 < len(value) else ""
            if nxt in ("*", "?", "\\"):
                chars.append(("lit", nxt))
                i += 2
                continue
            chars.append(("lit", c))
            i += 1
            continue
        chars.append(("wild" if c in "*?" else "lit", c))
        i += 1
    return chars


def _literal(value: str) -> str:
    """A value under an explicit modifier: escapes allowed, an unescaped wildcard is not."""
    chars = _tokens(value)
    if any(k == "wild" for k, c in chars):
        raise _Skip(_WILD)
    return "".join(c for k, c in chars)


def _analyse(value: str):
    """Split an unmodified Sigma value into (op, plain), honouring the pySigma escapes (see _tokens)."""
    chars = _tokens(value)
    if any(c == "?" for k, c in chars if k == "wild"):
        raise _Skip(_WILD)
    lead = bool(chars) and chars[0][0] == "wild"
    while chars and chars[0][0] == "wild":
        chars.pop(0)
    trail = bool(chars) and chars[-1][0] == "wild"
    while chars and chars[-1][0] == "wild":
        chars.pop()
    if any(k == "wild" for k, c in chars) or (not chars and (lead or trail)):
        raise _Skip(_WILD)
    plain = "".join(c for k, c in chars)
    op = "contains" if lead and trail else "endswith" if lead else "startswith" if trail else "eq"
    return op, plain


def _map_selection(sel, fmap, actor_fields, category, vocabulary, tax=None):
    tax = tax or {}
    if isinstance(sel, list) and sel and all(isinstance(s, dict) for s in sel):
        out = []
        for s in sel:
            m = _map_selection(s, fmap, actor_fields, category, vocabulary, tax)
            out.extend(m if isinstance(m, list) else [m])
        return out
    if not isinstance(sel, dict):
        raise _Skip("keyword list selections unsupported")
    contains_only = set(tax.get("contains_only") or [])
    rejects = tax.get("value_rejects") or {}
    alts_per_key = []  # each entry: list of alternative {key: values} dicts (OR); dict entries inside are ANDed
    for key, value in sel.items():
        name, sep, mods = str(key).partition("|")
        _check_values(value)
        if name not in fmap:
            if name in actor_fields:
                raise _Skip(f"field {name} not representable for category {category}")
            raise _Skip(f"unmapped field {name}")
        if fmap[name] not in vocabulary:
            raise _Skip(f"unmapped field {name}")
        values = [str(v) for v in value] if isinstance(value, list) else [str(value)]
        for v in values:
            rule_ = rejects.get(name)
            if rule_ and re.search(rule_["pattern"], v):
                raise _Skip(rule_["reason"])
        mod_list = mods.split("|") if mods else []
        plain_mods = all(m in _OP_MODS or m == "all" for m in mod_list)
        explicit = next((m for m in mod_list if m in _OP_MODS), None)
        if not plain_mods:  # let the library report the unsupported modifier
            alts_per_key.append([{fmap[name] + sep + mods: value if isinstance(value, list) else values[0]}])
            continue
        has_all = "all" in mod_list
        groups: dict[str, list[str]] = {}
        for v in values:
            if explicit:
                op, plain = explicit, _literal(v)
            else:
                op, plain = _analyse(v)
            if name in contains_only and op != "contains":
                raise _Skip(f"{name} only supported with contains")
            groups.setdefault(op, []).append(plain)

        def mk(op, vals):
            k = fmap[name] + ("" if op == "eq" else "|" + op) + ("|all" if has_all else "")
            return k, (vals if isinstance(value, list) else vals[0])

        if has_all:
            alts_per_key.append([dict(mk(op, vals) for op, vals in groups.items())])
        else:
            alts_per_key.append([dict([mk(op, vals)]) for op, vals in groups.items()])
    combos = [{}]
    for alts in alts_per_key:
        combos = [{**c, **a} for c in combos for a in alts]
    return combos[0] if len(combos) == 1 else combos


def _text(v):
    return v if isinstance(v, str) else None


def _author(v):
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return ", ".join(str(a) for a in v) or None
    return None


def convert_text(text: str, name: str, tax, vocabulary, catalog_ids=None, drop_statuses=(), require_tags=True):
    """Convert one Sigma rule text to (technique ids, Detection); raises _Skip with the reason when it can't.
    With require_tags=False a rule without an ATT&CK tag converts too (ids may then be []): the analyst's own
    rules carry their technique list beside the text."""
    try:
        rule = yaml.safe_load(text)
    except Exception as e:
        raise _Skip(f"YAML error: {str(e).splitlines()[0] if str(e) else type(e).__name__}")
    if not isinstance(rule, dict):
        raise _Skip("not a Sigma rule mapping")
    ids = []
    for tag in rule.get("tags") or []:
        m = _TAG.match(str(tag))
        if m and m.group(1).upper() not in ids:
            ids.append(m.group(1).upper())
    if not ids and require_tags:
        raise _Skip("no ATT&CK technique tag")
    status = _text(rule.get("status"))
    if status and status.lower() in {d.lower() for d in drop_statuses}:
        raise _Skip(f"status {status} excluded")
    if catalog_ids is not None and ids:
        resolved, first_missing = [], None
        for tid in ids:
            parent = tid.split(".")[0]
            use = tid if tid in catalog_ids else parent if parent != tid and parent in catalog_ids else None
            if use is None:
                first_missing = first_missing or tid
            elif use not in resolved:
                resolved.append(use)
        if not resolved:  # a rule keeps its resolvable tags; it is skipped only when none resolve
            raise _Skip(f"technique {first_missing} not in ATT&CK catalog")
        ids = resolved
    logsource = rule.get("logsource")
    product = logsource.get("product") if isinstance(logsource, dict) else None
    category = logsource.get("category") if isinstance(logsource, dict) else None
    os_name = None
    if product is not None and str(product).lower() in POSIX_PRODUCTS and category in POSIX_CATEGORIES:
        os_name = POSIX_PRODUCTS[str(product).lower()]   # Linux and macOS process, file and network rules
    elif product is not None and str(product).lower() != "windows":
        raise _Skip(f"non-Windows rule (product: {product})")
    service = logsource.get("service") if isinstance(logsource, dict) else None
    if category is None and service is not None:
        cat = (tax.get("services") or {}).get(str(service).lower()) if str(product).lower() == "windows" else None
        if cat is None:
            raise _Skip(f"unmapped logsource service {service}")
        category = f"service {service}"
    else:
        cat = tax["categories"].get(category)
    if cat is None:
        raise _Skip(f"unmapped logsource category {category}")
    det = rule.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise _Skip("detection has no condition")
    cond = det["condition"]
    if not isinstance(cond, str):
        raise _Skip("multiple conditions unsupported")
    if "|" in cond:
        raise _Skip("aggregation conditions unsupported")
    fmap = {**(tax.get("common") or {}), **(cat.get("fields") or {})}
    actors = set(tax.get("process_actor_fields") or [])
    block = {"condition": cond}
    for name, sel in det.items():
        if name not in ("condition", "timeframe"):
            block[name] = _map_selection(sel, fmap, actors, category, vocabulary, tax)
    ast = parse_detection_block(block)
    fps = rule.get("falsepositives")
    fps = [fps] if isinstance(fps, str) else fps or []
    detection = Detection(
        title=str(rule.get("title") or name), description=str(rule.get("description") or ""),
        false_positives=", ".join(str(f) for f in fps) or "Not documented",
        event=cat["event"], ast=ast, source="auto",
        sigma_id=str(rule["id"]) if rule.get("id") is not None else None,
        author=_author(rule.get("author")), level=_text(rule.get("level")), status=status,
        service=str(service).lower() if category == f"service {service}" else None, os=os_name)
    return ids, detection


def _convert(path: Path, tax, vocabulary, catalog_ids=None, drop_statuses=()):
    return convert_text(path.read_text(encoding="utf-8"), path.stem, tax, vocabulary, catalog_ids, drop_statuses)


def convert_folder(folder: Path, tax, vocabulary, catalog_ids=None, drop_statuses=()):
    """Yield ('ok', ids, detection) or ('skip', path, reason) for each rule file under folder."""
    for path in sorted(Path(folder).rglob("*.yml")):
        try:
            ids, detection = _convert(path, tax, vocabulary, catalog_ids, drop_statuses)
        except _Skip as e:
            yield "skip", str(path), str(e)
        except Exception as e:  # the importer never raises on a file
            yield "skip", str(path), str(e) or type(e).__name__
        else:
            yield "ok", ids, detection


def import_sigma_folder(folder: Path, taxonomy_path: Path, vocabulary: set[str],
                        catalog_ids: set[str] | None = None,
                        drop_statuses=("deprecated", "unsupported")) -> ImportReport:
    tax = yaml.safe_load(Path(taxonomy_path).read_text(encoding="utf-8"))
    report = ImportReport()
    by_id: dict[str, Technique] = {}
    for kind, a, b in convert_folder(folder, tax, vocabulary, catalog_ids, drop_statuses):
        if kind == "skip":
            report.skipped.append((a, b))
            continue
        for tid in a:
            tech = by_id.setdefault(tid, Technique(id=tid, name=tid, tactic="Imported", detections=[]))
            tech.detections.append(b)
        report.converted += 1
    report.techniques = list(by_id.values())
    return report
