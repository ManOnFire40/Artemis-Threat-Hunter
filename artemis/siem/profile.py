"""Map a discovered environment onto Artemis and save it as an environment profile (a SIEM target file).

suggest()        Inventory -> mapping (which sources hold each event kind, the field name for each Artemis field)
build_profile()  mapping -> a complete target mapping, checked by the same validator as bundled targets
save/list/load/delete_profile()   the data folder's siem-profiles/env_*.yaml

The bundled target of the platform (splunk_spl, qradar_aql, elastic_*) is the starting point: its dialect, query
template, event ids and field names are kept where the environment agrees, and replaced where it does not."""
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis.siem import PLATFORMS, PROFILE_DIR, PROFILE_PREFIX
from artemis.siem.inventory import Inventory
from artemis.versions import bundled_target, validate_target

PROFILE_ORDER = 100
STATUS = "environment"
_SPL_TABLE = ("host.name", "user.name", "process.image", "process.command_line", "parent.image", "file.full_name",
              "registry.path", "net.remote_ip", "dns.query")


# ---------------------------------------------------------------- knowledge

def load_knowledge(content_dir: Path) -> dict:
    return yaml.safe_load((Path(content_dir) / "siem_discovery.yaml").read_text(encoding="utf-8"))


def profiles_dir(data_dir: Path | None) -> Path | None:
    return None if data_dir is None else Path(data_dir) / PROFILE_DIR


def _platform_of(target_id: str) -> str:
    for p, info in PLATFORMS.items():
        if target_id in info["targets"]:
            return p
    raise ValueError(f"{target_id!r} is not a SIEM target Artemis can tailor")


# ---------------------------------------------------------------- field names per dialect

_ESQL_WRAP = re.compile(r"^(TO_STRING)\((.+)\)$")


def plain_name(dialect: str, value: str | None) -> str | None:
    """The field a target's mapping refers to: QRadar '"Process Path"' -> Process Path, ES|QL TO_STRING(x) -> x."""
    if value is None:
        return None
    v = str(value).strip()
    if dialect == "aql" and len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1]
    m = _ESQL_WRAP.match(v) if dialect == "esql" else None
    return m.group(2) if m else v


def render_name(dialect: str, name: str, like: str | None = None) -> str:
    """A discovered field name as the dialect writes it (wrapped like the bundled value it replaces)."""
    if dialect == "aql":
        return name if re.fullmatch(r"[a-z_][a-z0-9_]*", name) else '"' + name.replace('"', "") + '"'
    if dialect == "esql" and like is not None:
        m = _ESQL_WRAP.match(like)
        if m:
            return f"{m.group(1)}({name})"
    return name


def _find(candidates, available: dict) -> str | None:
    """First candidate present (exact name, then ignoring case). `available`: lower-case name -> real name."""
    exact = set(available.values())
    for c in candidates:
        if c in exact:
            return c
    for c in candidates:
        real = available.get(str(c).lower())
        if real:
            return real
    return None


# ---------------------------------------------------------------- suggest

def _channel_match(knowledge: dict, channel: str, name: str) -> bool:
    pattern = (knowledge.get("channels") or {}).get(channel)
    return bool(pattern and re.search(pattern, name, re.IGNORECASE))


def _source_text(src) -> str:
    return " ".join(str(v) for v in src.attrs.values()) or src.name


def _kind_sources(inv: Inventory, knowledge: dict, kind: str) -> tuple[list[str], str]:
    """(source ids, status) for one event kind. status: found | guessed | missing | unsupported."""
    spec = (knowledge.get("kinds") or {}).get(kind)
    if not spec:
        return [], "unsupported"
    channel, codes = spec.get("channel"), [str(c) for c in spec.get("codes") or []]
    named = [s for s in inv.sources if _channel_match(knowledge, channel, _source_text(s))]
    if channel == "windows":  # any Windows event log, except the Sysmon / PowerShell channels
        named = [s for s in named if not _channel_match(knowledge, "sysmon", _source_text(s))
                 and not _channel_match(knowledge, "powershell", _source_text(s))]
        if inv.platform == "qradar":  # one DSM carries Sysmon and Security events
            named = [s for s in inv.sources if _channel_match(knowledge, "windows", _source_text(s))]
        return [s.id for s in named], ("found" if named else "missing")
    with_codes = [s for s in named if any(c in s.codes for c in codes)]
    if with_codes:
        return [s.id for s in with_codes], "found"
    if not named or inv.platform == "qradar":  # QRadar: Sysmon events arrive through the Windows DSM
        by_code = [s for s in inv.sources if any(c in s.codes for c in codes)
                   and (inv.platform != "qradar" or _channel_match(knowledge, "windows", _source_text(s))
                        or _channel_match(knowledge, channel, _source_text(s)))]
        if by_code:
            return [s.id for s in by_code], "found"
    if named:
        return [s.id for s in named], "guessed"
    return [], "missing"


def _elastic_restrictable(base_filter: str | None) -> bool:
    """Only Sysmon event-id filters are narrowed to the Sysmon dataset."""
    return bool(base_filter) and "event.code" in base_filter and "event.category" not in base_filter


def _available(inv: Inventory, source_ids=None) -> dict:
    """lower-case name -> name, for the fields of the chosen sources (or all fields)."""
    names = set(inv.fields)
    if source_ids is not None:
        per = [s for s in inv.sources if s.id in set(source_ids) and s.fields]
        if per:
            names = {f for s in per for f in s.fields}
    return {n.lower(): n for n in names}


def suggest(inv: Inventory, target_id: str, content_dir: Path, vocabulary=None, kinds=None) -> dict:
    """The proposed mapping the analyst reviews. JSON-serializable."""
    platform = _platform_of(target_id)
    if inv.platform != platform:
        raise ValueError(f"this discovery result is from {inv.platform}, not {platform}")
    knowledge = load_knowledge(content_dir)
    base = bundled_target(content_dir, target_id)
    dialect = base["dialect"]
    if kinds is None or vocabulary is None:
        from artemis.versions import load_vocabulary
        vocabulary, kinds = load_vocabulary(content_dir)
    kind_specs = knowledge.get("kinds") or {}
    out_kinds = {}
    for kind in sorted(kinds):
        out_kinds[kind] = dict(zip(("sources", "status"), _kind_sources(inv, knowledge, kind)))
    # A kind of a channel that is collected (another kind of it was seen) but had no events in the sample window:
    # use the channel's sources rather than call it not collected.
    for kind, entry in out_kinds.items():
        channel = (kind_specs.get(kind) or {}).get("channel")
        if entry["status"] == "missing" and channel:
            seen = sorted({i for k, e in out_kinds.items() if e["status"] == "found"
                           and (kind_specs.get(k) or {}).get("channel") == channel for i in e["sources"]})
            if seen:
                entry.update(sources=seen, status="guessed")
    for kind, entry in out_kinds.items():
        base_filter = base.get("event_filters", {}).get(kind)
        if base_filter is None and not (platform != "elastic" and entry["sources"]):
            entry.update(sources=[], status="unsupported")
        elif platform == "elastic" and entry["status"] != "unsupported" and not _elastic_restrictable(base_filter):
            # ECS categorization (event.category/type) already selects these events across Sysmon, Winlogbeat and
            # Elastic Defend: narrowing to one dataset would drop the others.
            entry.update(sources=[], status="kept")
        elif platform == "elastic" and not entry["sources"]:
            entry.update(status="kept")
    used = sorted({i for k in out_kinds.values() for i in k["sources"]})
    available = _available(inv, used or None)
    fields_known = bool(available)
    aliases = knowledge.get("fields") or {}
    out_fields = {}
    overridden = {f for fmap in (base.get("field_overrides") or {}).values() for f in fmap}
    for f in sorted(vocabulary):
        base_value = (base.get("fields") or {}).get(f)
        plain = plain_name(dialect, base_value)
        if not fields_known:
            out_fields[f] = {"value": plain, "status": "unverified" if plain else "unmapped"}
            continue
        if plain is not None and _find([plain], available):
            out_fields[f] = {"value": _find([plain], available), "status": "kept"}
            continue
        if base_value is None and platform == "elastic":
            out_fields[f] = {"value": None, "status": "unmapped"}  # ECS: left out of the bundled map on purpose
            continue
        if base_value is None and f in overridden:
            out_fields[f] = {"value": None, "status": "unmapped"}  # mapped per kind only (field_overrides)
            continue
        hit = _find(aliases.get(f) or [], available)
        if hit:
            out_fields[f] = {"value": hit, "status": "matched"}
        elif base_value is not None and platform == "splunk":
            # Splunk fields come from a sample of events: a field of a rare event may simply not be in it.
            out_fields[f] = {"value": plain, "status": "not_seen"}
        else:
            out_fields[f] = {"value": None, "status": "missing" if base_value is not None else "unmapped"}
    over_aliases = knowledge.get("override_aliases") or {}
    out_over = {}
    for kind, fmap in (base.get("field_overrides") or {}).items():
        for f, base_value in fmap.items():
            plain = plain_name(dialect, base_value)
            hit = _find([plain], available) if fields_known else None
            status = "kept" if hit else "unverified"
            if fields_known and not hit:
                hit = _find(over_aliases.get(plain) or [], available)
                status = "matched" if hit else ("not_seen" if platform == "splunk" else "missing")
            out_over.setdefault(kind, {})[f] = {"value": hit or plain, "status": status}
    code_fields = (knowledge.get("event_code_fields") or {}).get(platform) or []
    code_field = inv.meta.get("event_code_field") or (_find(code_fields, {n.lower(): n for n in inv.fields})
                                                      if inv.fields else None) or (code_fields or [None])[0]
    mapping = {"target": target_id, "platform": platform, "kinds": out_kinds, "fields": out_fields,
               "overrides": out_over, "event_code_field": code_field}
    if platform == "elastic":
        mapping["index_pattern"] = inv.meta.get("index_pattern") or "logs-*"
    return mapping


# ---------------------------------------------------------------- build

def _spl_str(v: str) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _aql_str(v: str) -> str:
    return "'" + str(v).replace("'", "''") + "'"


def _either(parts: list[str], or_word: str) -> str:
    return parts[0] if len(parts) == 1 else "(" + f" {or_word} ".join(parts) + ")"


def _codes_clause(dialect: str, field: str, codes: list[str]) -> str | None:
    if not codes or not field:
        return None
    if dialect == "spl":
        return _either([f"{field}={c}" for c in codes], "OR")
    if dialect == "aql":
        return _either([f"{render_name('aql', field)} = {_aql_str(c)}" for c in codes], "OR")
    return None


def _spl_filter(sources, codes, code_field) -> str:
    groups = []
    for s in sources:
        a = s.attrs
        parts = [f"{k}={_spl_str(a[k])}" for k in ("index", "sourcetype", "source") if a.get(k)]
        groups.append(" ".join(parts) if len(sources) == 1 else "(" + " ".join(parts) + ")")
    where = groups[0] if len(groups) == 1 else "(" + " OR ".join(groups) + ")"
    clause = _codes_clause("spl", code_field, codes)
    return f"{where} {clause}" if clause else where


def _aql_filter(sources, codes, code_field) -> str:
    where = _either([f"LOGSOURCETYPENAME(devicetype) = {_aql_str(s.attrs['log_source_type'])}" for s in sources], "OR")
    clause = _codes_clause("aql", code_field, codes)
    return f"{where} AND {clause}" if clause else where


def _elastic_filter(dialect: str, base_filter: str, sources) -> str:
    if not sources:
        return base_filter
    if dialect == "elastic_kql":
        cond = _either([f'{s.attrs["field"]} : {_spl_str(s.attrs["value"])}' for s in sources], "or")
        return f"{cond} and ({base_filter})"
    if dialect == "eql":
        cond = _either([f'{s.attrs["field"]} == {_spl_str(s.attrs["value"])}' for s in sources], "or")
        cat, sep, rest = base_filter.partition(" where ")
        return f"{cat} where {cond} and ({rest})" if sep else f"any where {cond} and ({base_filter})"
    cond = _either([f'{s.attrs["field"]} == {_spl_str(s.attrs["value"])}' for s in sources], "OR")
    return f"{cond} AND ({base_filter})"


def slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", (name or "").lower()).strip("_")[:40]
    return s or "siem"


def _value(entry) -> str | None:
    if isinstance(entry, dict):
        entry = entry.get("value")
    if entry is None:
        return None
    entry = str(entry).strip()
    return entry or None


def build_profile(name: str, inv: Inventory, mapping: dict, content_dir: Path, profile_id: str | None = None) -> dict:
    """A complete SIEM target from the reviewed mapping. Raises ValueError when the result is not a valid target."""
    name = (name or "").strip()
    if not name:
        raise ValueError("give this environment a name")
    target_id = mapping["target"]
    platform = _platform_of(target_id)
    knowledge = load_knowledge(content_dir)
    base = bundled_target(content_dir, target_id)
    dialect = base["dialect"]
    by_id = {s.id: s for s in inv.sources}
    code_field = (mapping.get("event_code_field") or "").strip()

    fields = {}
    for f, entry in (mapping.get("fields") or {}).items():
        v = _value(entry)
        if v is not None:
            fields[f] = render_name(dialect, v, (base.get("fields") or {}).get(f))
    overrides = {}
    # A null override in the base target means "this field is not available for this event kind": keep it, or the
    # compiler would fall back to the global field for that kind.
    for kind, fmap in (base.get("field_overrides") or {}).items():
        for f, v in (fmap or {}).items():
            if v is None:
                overrides.setdefault(kind, {})[f] = None
    for kind, fmap in (mapping.get("overrides") or {}).items():
        for f, entry in fmap.items():
            v = _value(entry)
            like = ((base.get("field_overrides") or {}).get(kind) or {}).get(f)
            if v is not None:
                overrides.setdefault(kind, {})[f] = render_name(dialect, v, like)

    filters = {}
    for kind, entry in (mapping.get("kinds") or {}).items():
        base_filter = (base.get("event_filters") or {}).get(kind)
        status = entry.get("status")
        srcs = [by_id[i] for i in entry.get("sources") or [] if i in by_id]
        codes = [str(c) for c in (((knowledge.get("kinds") or {}).get(kind) or {}).get("codes") or [])]
        if status in ("unsupported", "off"):
            filters[kind] = None
        elif platform == "elastic":
            filters[kind] = None if base_filter is None else _elastic_filter(dialect, base_filter, srcs)
        elif not srcs:
            filters[kind] = None
        elif platform == "splunk":
            filters[kind] = _spl_filter(srcs, codes, code_field)
        else:
            filters[kind] = _aql_filter(srcs, codes, code_field)

    template = base["query_template"]
    if platform == "splunk":
        cols = []
        for f in _SPL_TABLE:
            v = fields.get(f)
            if v and v not in cols:
                cols.append(v)
        template = "{event_filter} {conditions} | table _time " + " ".join(cols)
    if dialect == "esql":
        pattern = (mapping.get("index_pattern") or "logs-*").strip()
        template = re.sub(r"^FROM\s+\S+", "FROM " + pattern, template)

    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lang = re.search(r"\(([^()]+)\)\s*$", base["label"])
    caveats = [f"Built from your {PLATFORMS[platform]['label']} environment ({name}) on {when}. "
               "Re-run Connect SIEM when your sources or field names change."]
    if dialect in ("elastic_kql", "eql"):
        caveats.append(f"Run in a data view or index pattern that covers {mapping.get('index_pattern') or 'logs-*'}.")
    caveats += [c for c in base.get("caveats") or [] if "verify" not in c.lower() and "unverified" not in c.lower()
                and "override" not in c.lower()]
    meta = {k: v for k, v in inv.meta.items() if k in ("url", "window", "mode", "index_pattern")}
    profile = {
        "id": profile_id or PROFILE_PREFIX + slug(f"{name}_{platform}_{dialect}"),
        "label": f"{name} ({lang.group(1) if lang else dialect.upper()})",
        "order": PROFILE_ORDER,
        "group": "siem",
        "dialect": dialect,
        "status": STATUS,
        "supported": True,
        "unsupported_message": None,
        "query_template": template,
        "event_filters": filters,
        "event_types": {},
        "fields": fields,
        "field_overrides": overrides,
        "caveats": caveats,
        "sources": [],
        "environment": {"name": name, "platform": platform, "base_target": target_id, "built": when,
                        **meta, "mapping": mapping, "inventory": inv.to_dict()},
    }
    if not any(filters.values()):
        raise ValueError("no event kind is mapped to a source, so no query could be built")
    validate_target(profile, profile["id"] + ".yaml")
    return profile


# ---------------------------------------------------------------- storage

def save_profile(data_dir: Path, profile: dict) -> Path:
    from artemis.myhunts import _atomic_write
    pid = str(profile.get("id") or "")
    if not re.fullmatch(PROFILE_PREFIX + r"[a-z0-9_]{1,80}", pid):
        raise ValueError("bad profile id")
    folder = profiles_dir(data_dir)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{pid}.yaml"
    _atomic_write(path, "# Written by Artemis Connect SIEM. Edit in the app (Settings > Connect SIEM).\n"
                  + yaml.safe_dump(profile, sort_keys=False, allow_unicode=True, width=1000))
    return path


def _profile_path(data_dir: Path, profile_id: str) -> Path:
    if not re.fullmatch(PROFILE_PREFIX + r"[a-z0-9_]{1,80}", str(profile_id or "")):
        raise ValueError("bad profile id")
    return profiles_dir(data_dir) / f"{profile_id}.yaml"


def load_profile(data_dir: Path, profile_id: str) -> dict:
    path = _profile_path(data_dir, profile_id)
    if not path.is_file():
        raise ValueError("no such environment")
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def delete_profile(data_dir: Path, profile_id: str) -> None:
    path = _profile_path(data_dir, profile_id)
    if not path.is_file():
        raise ValueError("no such environment")
    path.unlink()


def list_profiles(data_dir: Path | None) -> list[dict]:
    folder = profiles_dir(data_dir)
    if folder is None or not folder.is_dir():
        return []
    out = []
    for path in sorted(folder.glob(PROFILE_PREFIX + "*.yaml")):
        try:
            d = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            env = d.get("environment") or {}
            out.append({"id": d.get("id", path.stem), "label": d.get("label", path.stem),
                        "name": env.get("name", ""), "platform": env.get("platform", ""),
                        "target": env.get("base_target", ""), "built": env.get("built", ""),
                        "url": env.get("url", ""), "mode": env.get("mode", "")})
        except Exception as e:
            out.append({"id": path.stem, "label": path.name, "error": str(e).splitlines()[0]})
    return out
