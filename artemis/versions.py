"""Load target specs (KATA, KEDR Expert 8.0, SIEMs, EDR/XDR) and the generic vocabulary from content/."""
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from artemis.dialects import DIALECTS, EVENT_FILTERS


@dataclass
class VersionSpec:
    id: str
    label: str
    order: int
    dialect: str | None
    status: str
    supported: bool
    unsupported_message: str | None
    event_types: dict[str, str | None]
    fields: dict[str, str]
    sources: list[str]
    group: str = "kaspersky"
    event_filters: dict[str, str | None] = field(default_factory=dict)
    query_template: str | None = None
    field_overrides: dict[str, dict[str, str]] = field(default_factory=dict)
    caveats: list[str] = field(default_factory=list)
    unmapped_reason: str | None = None
    # Per event kind: a template that replaces query_template (cloud logs have their own columns).
    query_templates: dict[str, str] = field(default_factory=dict)
    # Linux and macOS hunts: {"linux": {"query_template"?, "event_filters"?, "caveats"?}}. An OS that is not
    # listed is not mapped on this target; an empty entry means the default filters already cover that OS.
    os_targets: dict[str, dict] = field(default_factory=dict)


def load_vocabulary(content_dir: Path) -> tuple[set[str], set[str]]:
    data = yaml.safe_load((Path(content_dir) / "vocabulary.yaml").read_text(encoding="utf-8"))
    return set(data["fields"]), set(data["event_kinds"])


def _resolve(name: str, raw: dict[str, tuple[Path, dict]], seen: tuple[str, ...] = ()) -> dict:
    """Return the file's data with `inherits` applied (fields/field_overrides copied, own keys win)."""
    path, d = raw[name]
    base_stem = d.get("inherits")
    if base_stem is None:
        return d
    if base_stem not in raw or base_stem in seen or base_stem == name:
        raise ValueError(f"{path.name}: inherits {base_stem!r} but no such file {base_stem}.yaml found")
    base = _resolve(base_stem, raw, seen + (name,))
    merged = dict(d)
    for key in ("fields", "field_overrides"):
        combined = dict(base.get(key) or {})
        combined.update(d.get(key) or {})
        if combined:
            merged[key] = combined
    return merged


# Platform groups in menu order. SIEM and EDR/XDR targets are templated: `<event filter>` + `(<conditions>)`.
GROUPS = ("kaspersky", "siem", "edr")
TEMPLATED_GROUPS = ("siem", "edr")
# Operating systems a detection can be written for besides Windows (the default).
OS_NAMES = ("linux", "macos")
OS_LABELS = {"linux": "Linux", "macos": "macOS"}
# Cloud and identity log kinds: only SIEMs that ingest these logs map them.
CLOUD_KINDS = ("cloud_api", "signin", "directory_audit", "okta")

_REQUIRED = ("id", "label", "order", "status", "supported")


def _build_spec(stem: str, path: Path, raw: dict[str, tuple[Path, dict]],
                require_id: bool = False) -> VersionSpec | None:
    """Validate one file (with `inherits` applied) and build its spec; None for a base file without an id.
    `require_id` is set when the file overrides a bundled target, so a missing id is an error, not a base file."""
    d = _resolve(stem, raw)
    if "id" not in d:
        if require_id:
            raise ValueError(f"{path.name}: missing required key(s) id")
        return None
    missing = [k for k in _REQUIRED if k not in d]
    if missing:
        raise ValueError(f"{path.name}: missing required key(s) {', '.join(missing)}")
    if not isinstance(d["order"], int) or isinstance(d["order"], bool):
        raise ValueError(f"{path.name}: order must be an integer")
    dialect = d.get("dialect")
    if dialect is not None and dialect not in DIALECTS:
        raise ValueError(f"{path.name}: unknown dialect {dialect!r}")
    group = d.get("group", "kaspersky")
    if group not in GROUPS:
        raise ValueError(f"{path.name}: group must be one of {', '.join(map(repr, GROUPS))}, got {group!r}")
    event_filters = d.get("event_filters") or {}
    query_template = d.get("query_template")
    if not isinstance(event_filters, dict):
        raise ValueError(f"{path.name}: event_filters must be a mapping")
    if query_template is not None and not isinstance(query_template, str):
        raise ValueError(f"{path.name}: query_template must be a string")
    for key in ("fields", "field_overrides", "event_types"):
        if not isinstance(d.get(key) or {}, dict):
            raise ValueError(f"{path.name}: {key} must be a mapping")
    templated = group in TEMPLATED_GROUPS
    if templated and (not event_filters or not query_template):
        raise ValueError(f"{path.name}: SIEM target needs event_filters and query_template")
    if templated and not all(p in query_template for p in ("{event_filter}", "{conditions}")):
        raise ValueError(f"{path.name}: SIEM query_template must contain {{event_filter}} and {{conditions}}")
    unmapped_reason = d.get("unmapped_reason")
    if unmapped_reason is not None and not isinstance(unmapped_reason, str):
        raise ValueError(f"{path.name}: unmapped_reason must be a string")
    if group == "kaspersky" and query_template is not None:
        event_filters = _templated_event_filters(path, d, dialect, query_template)
    if require_id and d["supported"] and dialect is None:
        raise ValueError(f"{path.name}: a supported target needs a dialect")
    caveats = d.get("caveats")
    if caveats is None:
        caveats = []
    if not _is_str_list(caveats):
        raise ValueError(f"{path.name}: caveats must be a list of strings")
    query_templates = d.get("query_templates") or {}
    if not isinstance(query_templates, dict) or not all(
            isinstance(t, str) and "{event_filter}" in t and "{conditions}" in t for t in query_templates.values()):
        raise ValueError(f"{path.name}: query_templates must map event kinds to templates with "
                         "{{event_filter}} and {{conditions}}")
    os_targets = d.get("os") or {}
    if not isinstance(os_targets, dict):
        raise ValueError(f"{path.name}: os must be a mapping")
    for os_name, entry in os_targets.items():
        if os_name not in OS_NAMES:
            raise ValueError(f"{path.name}: os {os_name!r} must be one of {', '.join(OS_NAMES)}")
        entry = entry or {}
        if not isinstance(entry, dict) or not set(entry) <= {"query_template", "event_filters", "caveats"}:
            raise ValueError(f"{path.name}: os.{os_name} may hold query_template, event_filters and caveats")
        t = entry.get("query_template")
        if t is not None and not (isinstance(t, str) and "{event_filter}" in t and "{conditions}" in t):
            raise ValueError(f"{path.name}: os.{os_name}.query_template needs {{event_filter}} and {{conditions}}")
        if not isinstance(entry.get("event_filters") or {}, dict) or not _is_str_list(entry.get("caveats") or []):
            raise ValueError(f"{path.name}: os.{os_name}: event_filters must be a mapping, caveats a list")
        os_targets[os_name] = entry
    return VersionSpec(
        id=d["id"], label=d["label"], order=d["order"], dialect=dialect,
        status=d["status"], supported=d["supported"],
        unsupported_message=d.get("unsupported_message"),
        event_types=d.get("event_types") or {}, fields=d.get("fields") or {},
        sources=d.get("sources") or [], group=group,
        event_filters=event_filters, query_template=query_template,
        field_overrides=d.get("field_overrides") or {},
        caveats=caveats,
        unmapped_reason=unmapped_reason,
        query_templates=query_templates,
        os_targets=os_targets,
    )


def _is_str_list(v) -> bool:
    return isinstance(v, list) and all(isinstance(c, str) and c.strip() for c in v)


def _templated_event_filters(path: Path, d: dict, dialect: str | None, query_template: str) -> dict:
    """A Kaspersky target with a query_template (KEDR Expert 8.0) builds each kind's event filter from its
    `event_types` value: null (unmapped), one value, or a list of values (rendered as IN)."""
    if dialect not in EVENT_FILTERS:
        raise ValueError(f"{path.name}: dialect {dialect!r} cannot build event filters from event_types "
                         f"(query_template needs one of {', '.join(sorted(EVENT_FILTERS))})")
    if d.get("event_filters"):
        raise ValueError(f"{path.name}: event_filters are built from event_types on this target; remove event_filters")
    if not all(p in query_template for p in ("{event_filter}", "{conditions}")):
        raise ValueError(f"{path.name}: query_template must contain {{event_filter}} and {{conditions}}")
    out = {}
    for kind, value in (d.get("event_types") or {}).items():
        ok = value is None or (isinstance(value, str) and value != "") or (
            isinstance(value, list) and value and all(isinstance(x, str) and x != "" for x in value))
        if not ok:
            raise ValueError(f"{path.name}: event_types.{kind} must be null, a value or a non-empty list of values")
        out[kind] = EVENT_FILTERS[dialect](value)
    return out


_PARTIAL_KEYS = {"id", "event_types", "caveats"}


def _is_partial(d: dict) -> bool:
    """An override holding only id + event_types (and optionally caveats) is merged onto the bundled target,
    so filling in EventType values does not freeze every other mapping of a later release."""
    return "event_types" in d and set(d) <= _PARTIAL_KEYS


def _merge_partial(override: tuple[Path, dict], base: dict) -> dict:
    path, d = override
    if d.get("id") != base.get("id"):
        raise ValueError(f"id {d.get('id')!r} does not match the bundled target {base.get('id')!r}")
    own = d.get("event_types")
    if not isinstance(own, dict):
        raise ValueError("event_types must be a mapping")
    known = base.get("event_types") or {}
    unknown = [k for k in own if k not in known]
    if unknown:
        raise ValueError(f"unknown event kind(s) in event_types: {', '.join(map(str, unknown))}")
    merged = dict(base)
    merged["event_types"] = {**known, **own}
    if "caveats" in d:
        own_caveats = d["caveats"]
        if not _is_str_list(own_caveats):
            raise ValueError("caveats must be a list of strings")
        kept = list(base.get("caveats") or [])
        merged["caveats"] = kept + [c for c in own_caveats if c not in kept]  # appended, never replacing
    return merged


def _read_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: top level must be a mapping")
    return data


def bundled_target(content_dir: Path, target_id: str) -> dict:
    """A bundled target's data (with `inherits` applied), looked up by its id."""
    raw = {p.stem: (p, _read_yaml(p)) for p in sorted((Path(content_dir) / "versions").glob("*.yaml"))}
    for stem, (_, d) in raw.items():
        if d.get("id") == target_id:
            return _resolve(stem, raw)
    raise ValueError(f"unknown target {target_id!r}")


def validate_target(data: dict, name: str = "profile.yaml") -> VersionSpec:
    """Build a spec from one complete target mapping (no `inherits`), raising ValueError when it is invalid."""
    path = Path(name)
    return _build_spec(path.stem, path, {path.stem: (path, data)}, require_id=True)


def load_versions(content_dir: Path, override: Path | None = None,
                  errors: list[str] | None = None, profiles: Path | None = None) -> list[VersionSpec]:
    """Load targets. A broken file in `override` falls back to the bundled file with the same stem (or is
    ignored when none exists) and is appended to `errors`; a broken bundled file is a developer error and raises.
    `profiles`: a folder of environment profiles (env_*.yaml, written by Connect SIEM), added as extra targets;
    a broken one is ignored and reported in `errors`."""
    bundled: dict[str, tuple[Path, dict]] = {}
    for path in sorted((Path(content_dir) / "versions").glob("*.yaml")):
        bundled[path.stem] = (path, _read_yaml(path))
    overrides: dict[str, tuple[Path, dict]] = {}
    errors = errors if errors is not None else []
    if override is not None:
        for path in sorted((Path(override) / "versions").glob("*.yaml")):
            try:
                overrides[path.stem] = (path, _read_yaml(path))
            except Exception as e:
                errors.append(f"versions/{path.name}: {_first_line(e)} (override ignored)")
    if profiles is not None and Path(profiles).is_dir():
        for path in sorted(Path(profiles).glob("env_*.yaml")):
            try:
                data = _read_yaml(path)
                if data.get("inherits"):
                    raise ValueError("an environment profile cannot use inherits")
                overrides[path.stem] = (path, data)
            except Exception as e:
                errors.append(f"siem-profiles/{path.name}: {_first_line(e)} (profile ignored)")
    for stem in list(overrides):
        if stem in bundled and _is_partial(overrides[stem][1]):
            try:
                overrides[stem] = (overrides[stem][0], _merge_partial(overrides[stem], bundled[stem][1]))
            except ValueError as e:
                errors.append(f"versions/{overrides[stem][0].name}: {_first_line(e)} (bundled file used)")
                del overrides[stem]
    raw = {**bundled, **overrides}
    by_id: dict[str, VersionSpec] = {}
    while True:
        by_id.clear()
        failed = None
        for stem, (path, _) in raw.items():
            try:
                require_id = stem in overrides and stem in bundled and "id" in bundled[stem][1]
                spec = _build_spec(stem, path, raw, require_id=require_id)
            except Exception as e:
                failed = (stem, e)
                break
            if spec is not None:
                by_id[spec.id] = spec
        if failed is None:
            break
        stem, err = failed
        chain = _chain(stem, raw)
        bad = [n for n in chain if n in overrides and raw[n][0] is overrides[n][0]]
        if not bad:
            raise err  # nothing overridden is involved: a bundled file is broken
        for n in bad:
            if n == stem:
                where = "bundled file used" if n in bundled else "override ignored"
                errors.append(f"versions/{overrides[n][0].name}: {_first_line(err)} ({where})")
            if n in bundled:
                raw[n] = bundled[n]
            else:
                del raw[n]
            del overrides[n]
    return sorted(by_id.values(), key=lambda s: (GROUPS.index(s.group), s.order))


def _chain(stem: str, raw: dict[str, tuple[Path, dict]]) -> list[str]:
    out = []
    while stem in raw and stem not in out:
        out.append(stem)
        stem = raw[stem][1].get("inherits")
    return out


def _first_line(e: Exception) -> str:
    return (str(e).splitlines() or [type(e).__name__])[0]
