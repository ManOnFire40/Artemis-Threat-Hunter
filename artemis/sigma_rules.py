"""Sigma rule text: parsing, ATT&CK tags and the SigmaRule record shared by bundle, generated and mine rules."""
import hashlib
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from artemis.detection_ast import And, Cond, Not, Or

_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def parse_sigma(text: str, default_title: str | None = None) -> tuple[dict | None, list[str]]:
    """Safe-load a Sigma rule; returns (rule, []) or (None, ["line N: ...", ...]). Never raises.
    With `default_title`, a rule without a title is accepted (the title is filled in)."""
    try:
        rule = yaml.safe_load(text)
    except Exception as e:  # YAMLError, but also ValueError (bad dates) and RecursionError
        mark = getattr(e, "problem_mark", None)
        problem = getattr(e, "problem", None) or (str(e).splitlines() or [""])[0] or type(e).__name__
        return None, [f"line {mark.line + 1}: {problem}" if mark else f"line 1: {problem}"]
    if not isinstance(rule, dict):
        return None, ["line 1: not a Sigma rule mapping"]
    errors = []
    if not rule.get("title"):
        if default_title:
            rule["title"] = default_title
        else:
            errors.append("line 1: missing title")
    if not isinstance(rule.get("logsource"), dict):
        errors.append("line 1: missing logsource mapping")
    det = rule.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        errors.append("line 1: missing detection with a condition")
    return (None, errors) if errors else (rule, [])


def techniques_from_tags(rule: dict) -> list[str]:
    out: list[str] = []
    tags = rule.get("tags") or []
    for tag in tags if isinstance(tags, list) else []:
        m = _TAG.match(str(tag))
        if m and m.group(1).upper() not in out:
            out.append(m.group(1).upper())
    return out


def resolve_techniques(ids: list[str], catalog_ids=None) -> list[str]:
    """Same resolution as convert_text: sub-technique -> parent when missing, unknown ids dropped."""
    if catalog_ids is None:
        return list(ids)
    out: list[str] = []
    for tid in ids:
        parent = tid.split(".")[0]
        use = tid if tid in catalog_ids else parent if parent != tid and parent in catalog_ids else None
        if use is not None and use not in out:
            out.append(use)
    return out


@dataclass
class SigmaRule:
    rule_id: str
    title: str
    text: str
    source: str
    author: str | None = None
    license: str | None = None
    reference: str | None = None
    level: str | None = None
    status: str | None = None
    tags: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)
    logsource: dict = field(default_factory=dict)
    convert_error: str | None = None
    origin: str | None = None
    created: str | None = None
    modified: str | None = None
    resolved_techniques: list[str] | None = None  # catalog-resolved; defaults to techniques
    from_hunt: bool = False  # written by Artemis from the analyst's built-once hunt (edit the hunt, not the rule)

    def __post_init__(self):
        if self.resolved_techniques is None:
            self.resolved_techniques = list(self.techniques)


def text_rule_id(text: str) -> str:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    return "sha256:" + hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _str(v) -> str | None:
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return ", ".join(str(a) for a in v) or None
    return None


def rule_from_text(text: str, source: str, *, techniques=None, license=None, origin=None,
                   default_title=None, catalog_ids=None) -> SigmaRule:
    rule, errors = parse_sigma(text, default_title)
    if rule is None:
        raise ValueError("; ".join(errors))
    from_tags = techniques_from_tags(rule)
    mapping = {t: f"tag attack.{t.lower()}" for t in from_tags}
    for t in techniques or []:
        t = str(t).upper()
        if t not in mapping:
            mapping[t] = "filed by you"
    refs = rule.get("references")
    reference = refs[0] if isinstance(refs, list) and refs else None
    tags = rule.get("tags")
    return SigmaRule(
        rule_id=str(rule["id"]) if rule.get("id") is not None else text_rule_id(text),
        title=str(rule["title"]), text=text, source=source, author=_str(rule.get("author")), license=license,
        reference=str(reference) if reference is not None else None,
        level=_str(rule.get("level")), status=_str(rule.get("status")),
        tags=[str(t) for t in tags] if isinstance(tags, list) else [],
        techniques=list(mapping), mapping=mapping, logsource=dict(rule["logsource"]), origin=origin,
        resolved_techniques=resolve_techniques(list(mapping), catalog_ids))


# ---------------------------------------------------------------- generated Sigma (curated detection -> rule)

GENERATED_AUTHOR = "Artemis (generated)"
GENERATED_LICENSE = "DRL 1.1"
GENERATED_SUFFIX = "Generated by Artemis Threat Hunter from a curated detection — review before deploying"
MINE_SUFFIX = "Generated by Artemis Threat Hunter from your hunt — review before deploying"
OUTSIDE_LOGS = "happens outside your environment's logs"
_OUTSIDE_TACTICS = ("Reconnaissance", "Resource Development")
_SIGMA_MODS = {"contains": "|contains", "startswith": "|startswith", "endswith": "|endswith", "eq": ""}


def reverse_taxonomy(tax: dict) -> dict:
    """Event kind -> (logsource, {generic field -> Sigma field}). The first category per event wins, except
    `registry` (registry_event; generate_sigma switches to registry_set when registry.value is used) and
    `winlog` (Security log). Categories with no fields (wmi_event) give no logsource."""
    out: dict[str, tuple[dict, dict]] = {}
    common = tax.get("common") or {}
    for category, cat in (tax.get("categories") or {}).items():
        fields = cat.get("fields") or {}
        if not fields or cat["event"] in out:
            continue
        fmap = {g: s for s, g in {**common, **fields}.items()}
        out[cat["event"]] = ({"category": category, "product": "windows"}, fmap)
    if "registry" in out and "registry_event" in (tax.get("categories") or {}):
        out["registry"] = ({"category": "registry_event", "product": "windows"}, out["registry"][1])
    services = tax.get("services") or {}
    if "security" in services:
        sec = services["security"]
        out[sec["event"]] = ({"product": "windows", "service": "security"},
                             {g: s for s, g in {**common, **(sec.get("fields") or {})}.items()})
    return out


def _service_logsource(tax: dict, service: str):
    """winlog detection with `service` -> (logsource, {generic field -> Sigma field}) or None if unknown."""
    svc = (tax.get("services") or {}).get(service)
    if svc is None:
        return None
    common = tax.get("common") or {}
    return ({"product": "windows", "service": service},
            {g: s for s, g in {**common, **(svc.get("fields") or {})}.items()})


class _NoSigma(Exception):
    pass


_NUMBER = re.compile(r"^(0|[1-9]\d{0,9})$")
# Strings a YAML 1.1 or 1.2 reader would take for a bool or number that PyYAML's resolver leaves unquoted.
_AMBIGUOUS = re.compile(r"^(y|Y|n|N|0o[0-7]+)$")


class _SigmaDumper(yaml.SafeDumper):
    pass


def _str_representer(dumper, data):
    if _AMBIGUOUS.match(data):
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="'")
    return dumper.represent_str(data)


_SigmaDumper.add_representer(str, _str_representer)


def _conds(node):
    if isinstance(node, Cond):
        yield node
    elif isinstance(node, Not):
        yield from _conds(node.child)
    else:
        for c in node.children:
            yield from _conds(c)


def _flatten(node):
    """Merge And-in-And and Or-in-Or (order kept); Not stays where it is."""
    if isinstance(node, Not):
        return Not(_flatten(node.child))
    if isinstance(node, (And, Or)):
        kids = []
        for c in node.children:
            c = _flatten(c)
            kids.extend(c.children if type(c) is type(node) else [c])
        return kids[0] if len(kids) == 1 else type(node)(tuple(kids))
    return node


def _escape(value: str) -> str:
    """Literal value -> Sigma value (pySigma SigmaString rules): `*` -> `\\*`, `?` -> `\\?`, and a run of
    backslashes that is followed by `\\`, `*` or `?` (i.e. any run of 2+, or one before a wildcard char) is
    written doubled. A single backslash before any other character, or at the end, stays as typed."""
    out, i, n = [], 0, len(value)
    while i < n:
        c = value[i]
        if c == "\\":
            j = i
            while j < n and value[j] == "\\":
                j += 1
            run = j - i
            nxt = value[j] if j < n else ""
            out.append("\\" * (2 * run) if run > 1 or nxt in ("*", "?") else "\\")
            i = j
            continue
        out.append("\\" + c if c in "*?" else c)
        i += 1
    return "".join(out)


class _Writer:
    """AST -> named selections + condition string. Order of conditions is kept exactly (queries compare as text)."""

    def __init__(self, fmap, tax):
        self.fmap = fmap
        self.contains_only = {s for s in (tax.get("contains_only") or [])}
        self.numeric = set(tax.get("numeric_fields") or [])
        self.rejects = tax.get("value_rejects") or {}
        self.selections: dict[str, dict] = {}
        self.counts = {"selection": 0, "filter": 0}

    def key(self, cond: Cond) -> str:
        sigma = self.fmap[cond.field]
        if sigma in self.contains_only and cond.op != "contains":
            raise _NoSigma(f"No Sigma equivalent for {cond.field} ({cond.op})")
        rule = self.rejects.get(sigma)
        if rule and re.search(rule["pattern"], cond.value):
            raise _NoSigma(f"No Sigma equivalent for {cond.field} ({rule['reason']})")
        return sigma + _SIGMA_MODS[cond.op]

    def value(self, cond: Cond):
        if cond.op == "eq" and self.fmap[cond.field] in self.numeric and _NUMBER.match(cond.value):
            return int(cond.value)
        return _escape(cond.value)

    def name(self, kind: str) -> str:
        n = self.counts[kind]
        self.counts[kind] += 1
        return kind if n == 0 else f"{kind}_{n}"

    def add(self, sel: dict, negated: bool) -> str:
        name = self.name("filter" if negated else "selection")
        self.selections[name] = sel
        return name

    @staticmethod
    def _list_or(node):
        """An Or of plain Conds on one field and operator -> that (field, op), else None."""
        if isinstance(node, Or) and all(isinstance(c, Cond) and not c.negate for c in node.children):
            first = node.children[0]
            if all((c.field, c.op) == (first.field, first.op) for c in node.children):
                return first
        return None

    def _item(self, node):
        """A selection item: (key, value, is_all_candidate) or None."""
        if isinstance(node, Cond) and not node.negate:
            return self.key(node), self.value(node), True
        first = self._list_or(node)
        if first is not None:
            return self.key(first), [self.value(c) for c in node.children], False
        return None

    def emit(self, node, negated=False) -> tuple[str, str]:
        """Return (expression, precedence) with precedence one of atom/and/or."""
        if isinstance(node, Cond) and node.negate:
            return self.emit(Not(Cond(node.field, node.op, node.value)), negated)
        if isinstance(node, Not):
            inner, prec = self.emit(node.child, not negated)
            return ("not " + (f"({inner})" if prec != "atom" else inner)), "atom"
        item = self._item(node)
        if item is not None:
            return self.add({item[0]: item[1]}, negated), "atom"
        if isinstance(node, And):
            return self._emit_and(node, negated)
        return self._emit_or(node, negated)

    def _emit_or(self, node, negated):
        """Runs of plain conditions on one field and operator share one selection (a value list means OR)."""
        parts: list[str] = []
        run_key, run_vals = None, []

        def flush():
            nonlocal run_key, run_vals
            if run_key is not None:
                parts.append(self.add({run_key: run_vals if len(run_vals) > 1 else run_vals[0]}, negated))
            run_key, run_vals = None, []

        for child in node.children:
            if isinstance(child, Cond) and not child.negate:
                key = self.key(child)
                if key != run_key:
                    flush()
                    run_key = key
                run_vals.append(self.value(child))
                continue
            flush()
            text, prec = self.emit(child, negated)
            parts.append(f"({text})" if prec == "and" else text)
        flush()
        if len(parts) == 1:
            return parts[0], "atom"
        return " or ".join(parts), "or"

    def _emit_and(self, node, negated):
        parts: list[str] = []
        sel: dict | None = None
        last_key = None
        last_all = False

        def flush():
            nonlocal sel, last_key
            if sel:
                parts.append(self.add(sel, negated))
            sel, last_key = None, None

        for child in node.children:
            item = self._item(child)
            if item is None:
                flush()
                text, prec = self.emit(child, negated)
                parts.append(f"({text})" if prec == "or" else text)
                continue
            key, val, single = item
            if sel is not None and single and last_key is not None and last_all and \
                    key == last_key.removesuffix("|all"):
                if not last_key.endswith("|all"):  # turn `f|op: a` into `f|op|all: [a, b]`, same position
                    sel = {(k + "|all" if k == last_key else k): ([v] if k == last_key else v)
                           for k, v in sel.items()}
                    last_key += "|all"
                sel[last_key].append(val)
                continue
            if sel is not None and (key in sel or key + "|all" in sel):
                flush()
            sel = sel if sel is not None else {}
            sel[key] = val
            last_key, last_all = key, single
        flush()
        if len(parts) == 1:
            return parts[0], "atom"
        return " and ".join(parts), "and"


def _tech_attr(technique, name, default=None):
    return technique.get(name, default) if isinstance(technique, dict) else getattr(technique, name, default)


def _tactics(technique) -> list[str]:
    if isinstance(technique, dict):
        return [t for t in technique.get("tactics") or [] if t and t != "Imported"]
    tactic = getattr(technique, "tactic", "")
    return [tactic] if tactic and tactic != "Imported" else []


def generated_rule_id(technique_id: str, title: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"artemis:{technique_id}:{title}"))


def generate_sigma(detection, technique, tax) -> tuple[str | None, str | None]:
    """Write a Sigma rule meaning exactly what `detection` means: (yaml_text, None) or (None, reason)."""
    if getattr(detection, "raw_queries", None) is not None or detection.ast is None:
        return None, "No Sigma equivalent for a pasted query"
    rev = reverse_taxonomy(tax)
    if detection.event not in rev:
        return None, f"No Sigma logsource for event {detection.event}"
    logsource, fmap = rev[detection.event]
    if detection.event == "winlog":
        service = getattr(detection, "service", None) or "security"
        found = _service_logsource(tax, service)
        if found is None:
            return None, f"No Sigma logsource for event winlog (service {service})"
        logsource, fmap = found
    for c in _conds(detection.ast):
        if c.field not in fmap:
            return None, f"No Sigma equivalent for {c.field}"
    os_name = getattr(detection, "os", None)
    if os_name:
        if logsource.get("category") not in ("process_creation", "file_event", "network_connection"):
            return None, f"No Sigma logsource for {os_name} event {detection.event}"
        logsource = {**logsource, "product": os_name}
    if detection.event == "registry" and any(c.field == "registry.value" for c in _conds(detection.ast)):
        logsource = {**logsource, "category": "registry_set"}
    writer = _Writer(fmap, tax)
    try:
        condition, _prec = writer.emit(_flatten(detection.ast))
    except _NoSigma as e:
        return None, str(e)
    tid = _tech_attr(technique, "id")
    mine = detection.source == "mine"
    suffix = MINE_SUFFIX if mine else GENERATED_SUFFIX
    desc = (detection.description or "").strip()
    tags = [f"attack.{t.lower().replace(' ', '-')}" for t in _tactics(technique)] + [f"attack.{tid.lower()}"]
    rule = {
        "title": detection.title,
        "id": generated_rule_id(tid, detection.title) if not mine or not detection.hunt_id
        else str(uuid.uuid5(uuid.NAMESPACE_URL, f"artemis:mine:{detection.hunt_id}")),
        "status": "experimental",
        "description": f"{desc} {suffix}" if desc else suffix,
        "author": (detection.author or "unknown") if mine else GENERATED_AUTHOR,
        "tags": tags,
        "logsource": logsource,
        "detection": {**writer.selections, "condition": condition},
        "falsepositives": [detection.false_positives] if detection.false_positives else [],
        "level": detection.level or "medium",
    }
    text = yaml.dump(rule, Dumper=_SigmaDumper, sort_keys=False, allow_unicode=True, width=10_000,
                     default_flow_style=False)
    return text, None


def generated_rules(techniques, tax) -> tuple[list[SigmaRule], dict[str, list[str]]]:
    """Rules for every curated (and built-once mine) detection that has a Sigma equivalent, plus
    `{technique id: ["<title>: <reason>", ...]}` for the detections that produced none."""
    rules: list[SigmaRule] = []
    reasons: dict[str, list[str]] = {}
    for tech in techniques:
        tid = _tech_attr(tech, "id")
        for det in _tech_attr(tech, "detections", []) or []:
            if det.source not in ("curated", "mine"):
                continue
            text, reason = generate_sigma(det, tech, tax)
            if text is None:
                reasons.setdefault(tid, []).append(f"{det.title}: {reason}")
                continue
            source = "mine" if det.source == "mine" else "generated"
            r = rule_from_text(text, source, license=None if source == "mine" else GENERATED_LICENSE,
                               origin=f"{tid}: {det.title}")
            r.created, r.modified = getattr(det, "created", None), getattr(det, "modified", None)
            rules.append(r)
    return rules, reasons


def load_not_applicable(content_dir) -> dict[str, str]:
    """content/sigma_not_applicable.yaml: technique id -> reason; {} when missing or unreadable."""
    try:
        data = yaml.safe_load((Path(content_dir) / "sigma_not_applicable.yaml").read_text(encoding="utf-8")) or {}
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except Exception:  # a broken file means no extra entries, never a crash
        return {}


def sigma_empty_reason(technique: dict, not_applicable: dict[str, str]) -> str | None:
    """The reason Sigma doesn't apply to this technique (shown as `Sigma doesn't apply: <reason>`), else None."""
    tid = technique.get("id")
    if tid in not_applicable:
        return not_applicable[tid]
    if any(t in _OUTSIDE_TACTICS for t in technique.get("tactics") or []):
        return OUTSIDE_LOGS
    return None
