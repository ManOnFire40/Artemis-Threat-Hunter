"""Check a Sigma rule before it is deployed: lint it, then run it against sample logs.

lint(text)                  errors, warnings and hints, each with the line it is about
load_events(name, data)     sample logs as flat field -> value dicts: Windows Event Viewer XML ("Save as XML",
                            wevtutil /f:xml), JSON (one object, an array, or one object per line, e.g. Winlogbeat
                            or EVTX-to-JSON output) and, on Windows, .evtx files read through wevtutil
test_rule(text, events)     which events the rule matches, evaluated natively (Sigma semantics, not through a
                            query conversion), with the selections that matched

The evaluator covers the Sigma 2 specification minus correlations: selections as maps, lists of maps and keyword
lists, value wildcards (* and ?), the modifiers contains / startswith / endswith / all / re (with i, m, s) /
cased / exists / windash / base64 / base64offset / wide / utf16le / utf16be / cidr / lt / lte / gt / gte,
and conditions with and / or / not, parentheses, `1 of x*`, `all of x*` and `them`."""
import base64
import ipaddress
import json
import re
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import date, datetime

import yaml

STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
LEVELS = ("informational", "low", "medium", "high", "critical")
TOP_KEYS = {"title", "id", "name", "related", "taxonomy", "status", "description", "license", "references", "author",
            "date", "modified", "tags", "logsource", "detection", "fields", "falsepositives", "level", "scope",
            "simulation", "regression_tests_path"}
MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cased", "exists", "windash",
             "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "cidr", "lt", "lte", "gt", "gte",
             "expand", "fieldref"}
_TAG = re.compile(r"^(attack\.(t\d{4}(\.\d{3})?|g\d{4}|s\d{4}|[a-z_-]+)|car\.\d{4}-\d{2}-\d{3}|cve\.\d{4}-\d+|"
                  r"detection\.[a-z_-]+|tlp\.[a-z_-]+|stp\.[\w.-]+)$")
MAX_EVENTS = 200_000
MAX_MATCHES = 100

# Sysmon / Security / PowerShell event ids per Sigma Windows log source category (scope for the sample test).
CATEGORY_EVENT_IDS = {
    "process_creation": {1, 4688}, "file_change": {2}, "network_connection": {3, 5156},
    "process_termination": {5, 4689}, "driver_load": {6}, "image_load": {7}, "create_remote_thread": {8},
    "raw_access_thread": {9}, "process_access": {10}, "file_event": {11}, "registry_add": {12},
    "registry_delete": {12}, "registry_set": {13}, "registry_rename": {14}, "registry_event": {12, 13, 14},
    "create_stream_hash": {15}, "pipe_created": {17, 18}, "wmi_event": {19, 20, 21}, "dns_query": {22},
    "file_delete": {23, 26}, "clipboard_capture": {24}, "process_tampering": {25}, "file_block_executable": {27},
    "ps_module": {4103}, "ps_script": {4104}, "ps_classic_start": {400}, "ps_classic_provider_start": {600},
}
SERVICE_CHANNELS = {
    "security": "security", "system": "system", "application": "application", "sysmon": "sysmon",
    "powershell": "powershell", "powershell-classic": "windows powershell", "taskscheduler": "taskscheduler",
    "wmi": "wmi-activity", "dns-server": "dns server", "windefend": "windows defender", "bits-client": "bits-client",
    "codeintegrity-operational": "codeintegrity", "firewall-as": "firewall", "printservice-admin": "printservice",
    "terminalservices-localsessionmanager": "localsessionmanager", "appxdeployment-server": "appxdeployment",
}
# Security 4688 names its fields differently from Sysmon 1: alias them so process_creation rules apply to both.
ALIASES = {"Image": ("NewProcessName",), "ParentImage": ("ParentProcessName",), "User": ("SubjectUserName",),
           "TargetFilename": ("TargetFileName",)}


class CheckError(Exception):
    """User-facing reason the rule or the sample could not be checked."""


# ------------------------------------------------------------------------------------------------ lint

def _line_of(text: str, key: str, nested: bool = False) -> int:
    pat = re.compile((r"^\s+" if nested else r"^") + re.escape(key) + r"\s*:", re.M)
    m = pat.search(text or "")
    return text.count("\n", 0, m.start()) + 1 if m else 1


def _issue(level, line, message):
    return {"level": level, "line": line, "message": message}


def _selection_names(cond: str) -> list[str]:
    words = re.findall(r"[^\s()]+", cond or "")
    skip = {"and", "or", "not", "of", "them", "all", "any", "1"}
    return [w for w in words if w.lower() not in skip and not w.isdigit()]


def lint(text: str) -> list[dict]:
    """Every problem found, worst first. `error`: the rule will not load or match; `warning`: it breaks a Sigma
    convention (SigmaHQ would reject it); `hint`: worth a look."""
    out = []
    if not isinstance(text, str) or not text.strip():
        return [_issue("error", 1, "the rule is empty")]
    try:
        rule = yaml.safe_load(text)
    except Exception as e:
        mark = getattr(e, "problem_mark", None)
        problem = getattr(e, "problem", None) or (str(e).splitlines() or [""])[0] or type(e).__name__
        return [_issue("error", mark.line + 1 if mark else 1, f"YAML: {problem}")]
    if not isinstance(rule, dict):
        return [_issue("error", 1, "a Sigma rule is a YAML mapping (key: value lines)")]
    L = lambda k: _line_of(text, k)  # noqa: E731

    # Required parts.
    title = rule.get("title")
    if not title:
        out.append(_issue("error", 1, "missing title"))
    elif not isinstance(title, str):
        out.append(_issue("error", L("title"), "title must be text"))
    elif len(title) > 256:
        out.append(_issue("warning", L("title"), "title is longer than 256 characters"))
    ls = rule.get("logsource")
    if not isinstance(ls, dict) or not ls:
        out.append(_issue("error", L("logsource"), "missing logsource (category, product or service)"))
    else:
        if not any(k in ls for k in ("category", "product", "service")):
            out.append(_issue("error", L("logsource"), "logsource needs a category, product or service"))
        if ls.get("product") is None:
            out.append(_issue("hint", L("logsource"), "logsource has no product (for example product: windows)"))
        elif str(ls.get("product")).lower() != "windows":
            out.append(_issue("hint", L("product"),
                              f"product {ls.get('product')}: Artemis converts and tests Windows rules only"))
        cat = ls.get("category")
        if cat is not None and str(cat).lower() != cat:
            out.append(_issue("warning", L("category"), "category should be lower case"))
    det = rule.get("detection")
    if not isinstance(det, dict):
        out.append(_issue("error", L("detection"), "missing detection mapping"))
    else:
        out += _lint_detection(text, det)

    # Metadata conventions.
    rid = rule.get("id")
    if rid is None:
        out.append(_issue("warning", 1, "missing id: add a UUID (for example " + str(uuid.uuid4()) + ")"))
    else:
        try:
            uuid.UUID(str(rid))
        except ValueError:
            out.append(_issue("warning", L("id"), "id is not a UUID"))
    status = rule.get("status")
    if status is None:
        out.append(_issue("warning", 1, "missing status (stable, test, experimental, deprecated, unsupported)"))
    elif str(status) not in STATUSES:
        out.append(_issue("warning", L("status"), f"status {status!r} is not one of {', '.join(STATUSES)}"))
    level = rule.get("level")
    if level is None:
        out.append(_issue("warning", 1, "missing level (informational, low, medium, high, critical)"))
    elif str(level) not in LEVELS:
        out.append(_issue("warning", L("level"), f"level {level!r} is not one of {', '.join(LEVELS)}"))
    if not rule.get("description"):
        out.append(_issue("warning", 1, "missing description"))
    if not rule.get("author"):
        out.append(_issue("hint", 1, "missing author"))
    for key in ("date", "modified"):
        v = rule.get(key)
        if v is None:
            if key == "date":
                out.append(_issue("hint", 1, "missing date (YYYY-MM-DD)"))
            continue
        if isinstance(v, (date, datetime)):
            continue
        if re.match(r"^\d{4}/\d{2}/\d{2}$", str(v)):
            out.append(_issue("warning", L(key), f"{key} uses the old YYYY/MM/DD form: write YYYY-MM-DD"))
        else:
            out.append(_issue("warning", L(key), f"{key} {v!r} is not a YYYY-MM-DD date"))
    tags = rule.get("tags")
    if tags is None:
        out.append(_issue("warning", 1, "no tags: add the ATT&CK technique (for example attack.t1059.001)"))
    elif not isinstance(tags, list):
        out.append(_issue("error", L("tags"), "tags must be a list"))
    else:
        if not any(re.match(r"^attack\.t\d{4}", str(t), re.I) for t in tags):
            out.append(_issue("warning", L("tags"), "no ATT&CK technique tag (attack.tNNNN): Artemis can't file it"))
        for t in tags:
            if not _TAG.match(str(t)):
                why = "tags are lower case" if _TAG.match(str(t).lower()) else "unknown tag form"
                out.append(_issue("warning", L("tags"), f"tag {t!r}: {why}"))
        if len(set(map(str, tags))) != len(tags):
            out.append(_issue("hint", L("tags"), "duplicate tags"))
    for key in ("references", "falsepositives", "fields"):
        v = rule.get(key)
        if v is not None and not isinstance(v, list):
            out.append(_issue("warning", L(key), f"{key} should be a list"))
    if rule.get("falsepositives") is None:
        out.append(_issue("hint", 1, "missing falsepositives"))
    for key in rule:
        if key not in TOP_KEYS:
            out.append(_issue("hint", L(str(key)), f"unknown top-level key {key!r}"))
    rank = {"error": 0, "warning": 1, "hint": 2}
    return sorted(out, key=lambda i: (rank[i["level"]], i["line"]))


def _lint_detection(text: str, det: dict) -> list[dict]:
    out = []
    cond = det.get("condition")
    line = _line_of(text, "condition", nested=True)
    if cond is None:
        return [_issue("error", _line_of(text, "detection"), "detection has no condition")]
    conds = cond if isinstance(cond, list) else [cond]
    names = [k for k in det if k not in ("condition", "timeframe")]
    if not names:
        out.append(_issue("error", _line_of(text, "detection"), "detection has no selection"))
    used = set()
    for c in conds:
        if not isinstance(c, str):
            out.append(_issue("error", line, "condition must be text"))
            continue
        if "|" in c:
            out.append(_issue("hint", line, "aggregation (| count ...) is Sigma 1 syntax: use a correlation rule; "
                                            "Artemis ignores it when testing"))
        try:
            _Cond(c.split("|")[0], {n: (lambda e: (False, [])) for n in names}).parse()
        except CheckError as e:
            if not str(e).startswith("no selection"):  # unknown names are reported once, below
                out.append(_issue("error", line, f"condition: {e}"))
        for w in _selection_names(c.split("|")[0]):
            hits = [n for n in names if _glob(w, n)]
            if not hits:
                out.append(_issue("error", line, f"condition names {w!r} but there is no such selection"))
            used.update(hits)
        if re.search(r"\bthem\b", c):
            used.update(names)
    for n in names:
        if n not in used:
            out.append(_issue("warning", _line_of(text, n, True), f"selection {n!r} is not used in the condition"))
        out += _lint_selection(text, n, det[n])
    if isinstance(cond, list) and len(cond) > 1:
        out.append(_issue("hint", line, "several conditions: each one is tested on its own"))
    return out


def _lint_selection(text, name, sel) -> list[dict]:
    out = []
    line = _line_of(text, name, True)
    maps = sel if isinstance(sel, list) and all(isinstance(x, dict) for x in sel) else [sel] if isinstance(sel, dict) else []
    if not maps:
        if isinstance(sel, (list, str, int)):
            return out  # keyword selection
        return [_issue("error", line, f"selection {name!r} must be a map, a list of maps or a list of keywords")]
    for m in maps:
        if not m:
            out.append(_issue("error", line, f"selection {name!r} is empty"))
        for key, value in m.items():
            parts = str(key).split("|")
            for mod in parts[1:]:
                if mod not in MODIFIERS:
                    out.append(_issue("error", _line_of(text, str(key), True) if str(key) in text else line,
                                      f"unknown modifier {mod!r} on {parts[0] or 'keywords'}"))
            mods = parts[1:]
            if "re" in mods:
                for v in value if isinstance(value, list) else [value]:
                    try:
                        re.compile(str(v))
                    except re.error as e:
                        out.append(_issue("error", line, f"bad regular expression {v!r}: {e}"))
            if ("contains" in mods or "startswith" in mods or "endswith" in mods) and any(
                    isinstance(v, str) and (v.startswith("*") or v.endswith("*")) for v in _listify(value)):
                out.append(_issue("hint", line, f"{key}: a * at the edge is redundant with the modifier"))
            if "all" in mods and not isinstance(value, list):
                out.append(_issue("hint", line, f"{key}: |all on a single value does nothing"))
            if "fieldref" in mods or "expand" in mods:
                out.append(_issue("hint", line, f"{key}: |{'fieldref' if 'fieldref' in mods else 'expand'} is not "
                                                "evaluated by the Artemis sample test"))
    return out


def _listify(v):
    return v if isinstance(v, list) else [v]


# ------------------------------------------------------------------------------------------- evaluator

def _glob(pattern: str, name: str) -> bool:
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), name) is not None


def _wildcard_regex(value: str, mode: str) -> str:
    """A Sigma value with * / ? wildcards (\\* \\? \\\\ escapes) as an anchored regex body."""
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    body = "".join(out)
    if mode == "contains":
        body = ".*" + body + ".*"
    elif mode == "startswith":
        body = body + ".*"
    elif mode == "endswith":
        body = ".*" + body
    return body


def _windash(v: str) -> list[str]:
    out = {v}
    for a, b in (("-", "/"), ("-", "–"), ("-", "—"), ("-", "―")):
        out.add(re.sub(r"(?<![\w])" + re.escape(a), b, v))
    out.add(re.sub(r"(?<![\w])/", "-", v))
    return sorted(out)


def _encode(v: str, mods: list[str]) -> list[str]:
    if "wide" in mods or "utf16le" in mods:
        raw = v.encode("utf-16-le")
    elif "utf16be" in mods:
        raw = v.encode("utf-16-be")
    elif "utf16" in mods:
        raw = v.encode("utf-16")
    else:
        raw = v.encode("utf-8")
    if "base64offset" in mods:
        outs = []
        for i in range(3):
            enc = base64.b64encode(b"\0" * i + raw).decode()
            start = (0, 2, 3)[i]
            end = len(enc) - {0: 0, 1: 3, 2: 2}[(len(raw) + i) % 3]
            outs.append(enc[start:end])
        return outs
    if "base64" in mods:
        return [base64.b64encode(raw).decode()]
    return [v]


def _value_matcher(value, mods: list[str]):
    """A function(str | None) -> bool for one Sigma value under `mods`."""
    if value is None:
        return lambda s: s is None or s == ""
    if "exists" in mods:
        want = bool(value) if isinstance(value, bool) else str(value).lower() == "true"
        return lambda s: (s is not None) == want
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)

        def cidr(s):
            try:
                return s is not None and ipaddress.ip_address(str(s).strip()) in net
            except ValueError:
                return False
        return cidr
    for op in ("lt", "lte", "gt", "gte"):
        if op in mods:
            ref = float(value)
            cmp = {"lt": float.__lt__, "lte": float.__le__, "gt": float.__gt__, "gte": float.__ge__}[op]

            def num(s, cmp=cmp, ref=ref):
                try:
                    return s is not None and cmp(float(s), ref)
                except ValueError:
                    return False
            return num
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        rx = re.compile(str(value), flags)
        return lambda s: s is not None and rx.search(str(s)) is not None
    if isinstance(value, bool):
        value = "true" if value else "false"
    text = str(value)
    variants = _windash(text) if "windash" in mods else [text]
    variants = [e for v in variants for e in _encode(v, mods)]
    mode = next((m for m in ("contains", "startswith", "endswith") if m in mods), "eq")
    if "base64offset" in mods and mode == "eq":
        mode = "contains"
    flags = 0 if "cased" in mods else re.I
    rxs = [re.compile(_wildcard_regex(v, mode), flags | re.S) for v in variants]
    return lambda s: s is not None and any(r.fullmatch(str(s)) for r in rxs)


def _lookup(event: dict, field: str):
    if field in event:
        return event[field]
    low = event.get("__lower__")
    if low is not None and field.lower() in low:
        return low[field.lower()]
    for alias in ALIASES.get(field, ()):
        if alias in event:
            return event[alias]
    return None


def _field_matcher(key: str, value):
    parts = str(key).split("|")
    field, mods = parts[0], parts[1:]
    bad = [m for m in mods if m not in MODIFIERS]
    if bad:
        raise CheckError(f"unknown modifier {bad[0]!r}")
    if "fieldref" in mods:
        def ref(e, refs=_listify(value)):
            got = _lookup(e, field)
            return got is not None and any(str(got).lower() == str(_lookup(e, r) or "").lower() for r in refs)
        return ref
    values = value if isinstance(value, list) else [value]
    matchers = [_value_matcher(v, mods) for v in values] or [lambda s: False]
    want_all = "all" in mods
    if not field:  # keywords with modifiers: any field value
        def kw(e):
            vals = [str(v) for k, v in e.items() if k != "__lower__"]
            hit = [any(m(v) for v in vals) for m in matchers]
            return all(hit) if want_all else any(hit)
        return kw

    def check(e):
        got = _lookup(e, field)
        items = got if isinstance(got, list) else [got]
        hit = [any(m(None if x is None else str(x)) for x in items) for m in matchers]
        return all(hit) if want_all else any(hit)
    return check


def _selection(sel):
    if isinstance(sel, dict):
        checks = [_field_matcher(k, v) for k, v in sel.items()]
        return lambda e: all(c(e) for c in checks)
    if isinstance(sel, list) and sel and all(isinstance(x, dict) for x in sel):
        subs = [_selection(x) for x in sel]
        return lambda e: any(s(e) for s in subs)
    if isinstance(sel, (list, str, int)):
        words = [str(w) for w in _listify(sel)]
        rxs = [re.compile(_wildcard_regex(w, "contains"), re.I | re.S) for w in words]
        return lambda e: any(r.fullmatch(str(v)) for r in rxs for k, v in e.items() if k != "__lower__")
    raise CheckError("a selection must be a map, a list of maps or a list of keywords")


class _Cond:
    """Recursive-descent parser for a Sigma condition into a function(event) -> (bool, matched names)."""

    def __init__(self, text: str, sels: dict):
        self.toks = re.findall(r"\(|\)|[^\s()]+", text or "")
        self.i = 0
        self.sels = sels

    def peek(self):
        return self.toks[self.i].lower() if self.i < len(self.toks) else None

    def take(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def parse(self):
        if not self.toks:
            raise CheckError("the condition is empty")
        f = self.or_()
        if self.i != len(self.toks):
            raise CheckError(f"unexpected {self.toks[self.i]!r}")
        return f

    def or_(self):
        parts = [self.and_()]
        while self.peek() == "or":
            self.take()
            parts.append(self.and_())
        if len(parts) == 1:
            return parts[0]

        def f(e):
            names, ok = [], False
            for p in parts:
                r, n = p(e)
                if r:
                    ok = True
                    names += n
            return ok, names
        return f

    def and_(self):
        parts = [self.not_()]
        while self.peek() == "and":
            self.take()
            parts.append(self.not_())
        if len(parts) == 1:
            return parts[0]

        def f(e):
            names = []
            for p in parts:
                r, n = p(e)
                if not r:
                    return False, []
                names += n
            return True, names
        return f

    def not_(self):
        if self.peek() == "not":
            self.take()
            inner = self.not_()
            return lambda e: (not inner(e)[0], [])
        return self.atom()

    def atom(self):
        t = self.peek()
        if t is None:
            raise CheckError("the condition ends too early")
        if t == "(":
            self.take()
            f = self.or_()
            if self.peek() != ")":
                raise CheckError("missing )")
            self.take()
            return f
        if t == ")":
            raise CheckError("unexpected )")
        if t in ("and", "or"):
            raise CheckError(f"unexpected {t!r}")
        if (t.isdigit() or t in ("all", "any")) and self.i + 1 < len(self.toks) and self.toks[self.i + 1].lower() == "of":
            q = self.take().lower()
            self.take()
            if self.peek() is None:
                raise CheckError("'of' needs a selection pattern or 'them'")
            pat = self.take()
            names = list(self.sels) if pat.lower() == "them" else [n for n in self.sels if _glob(pat, n)]
            if not names:
                raise CheckError(f"no selection matches {pat!r}")
            fs = [(n, self.sels[n]) for n in names]
            need = len(fs) if q == "all" else 1 if q == "any" else int(q)

            def of(e):
                hits = [n for n, f in fs if f(e)[0]]
                return len(hits) >= need, hits
            return of
        name = self.take()
        if name not in self.sels:
            raise CheckError(f"no selection called {name!r}")
        f = self.sels[name]

        def one(e):
            ok = f(e)[0]
            return ok, [name] if ok else []
        return one


def compile_rule(rule: dict):
    """(matcher, scope) for a parsed rule; matcher(event) -> (bool, matched selections)."""
    det = rule.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise CheckError("the rule has no detection with a condition")
    sels = {}
    for name, sel in det.items():
        if name in ("condition", "timeframe"):
            continue
        s = _selection(sel)
        sels[name] = (lambda s: lambda e: (s(e), []))(s)
    conds = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    fs = [_Cond(str(c).split("|")[0], sels).parse() for c in conds]

    def match(e):
        for f in fs:
            ok, names = f(e)
            if ok:
                return True, sorted(set(names))
        return False, []
    return match


def in_scope(rule: dict, event: dict) -> bool:
    """Whether the sample event belongs to the rule's log source (events without an id or channel always do)."""
    ls = rule.get("logsource") if isinstance(rule.get("logsource"), dict) else {}
    cat = str(ls.get("category") or "").lower()
    svc = str(ls.get("service") or "").lower()
    eid = _lookup(event, "EventID")
    channel = str(_lookup(event, "Channel") or "").lower()
    if cat in CATEGORY_EVENT_IDS and eid is not None:
        try:
            if int(str(eid).strip()) not in CATEGORY_EVENT_IDS[cat]:
                return False
        except ValueError:
            pass
        if cat in ("process_creation",) and channel and "sysmon" not in channel and "security" not in channel:
            return False
    if svc and channel:
        want = SERVICE_CHANNELS.get(svc, svc)
        if want not in channel:
            return False
    return True


# --------------------------------------------------------------------------------------- sample logs

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_event(ev) -> dict:
    out = {}
    for child in ev:
        name = _local(child.tag)
        if name == "System":
            for s in child:
                sn = _local(s.tag)
                if sn == "Provider":
                    out["Provider_Name"] = s.get("Name")
                elif sn == "TimeCreated":
                    out["TimeCreated"] = s.get("SystemTime")
                elif sn == "Execution":
                    out["ProcessID"], out["ThreadID"] = s.get("ProcessID"), s.get("ThreadID")
                elif sn == "Security":
                    if s.get("UserID"):
                        out["UserID"] = s.get("UserID")
                else:
                    out[sn] = (s.text or "").strip()
        elif name == "EventData":
            unnamed = []
            for d in child:
                if d.get("Name"):
                    out[d.get("Name")] = d.text or ""
                elif d.text:
                    unnamed.append(d.text)
            if unnamed:
                out["Data"] = unnamed if len(unnamed) > 1 else unnamed[0]
        elif name == "UserData":
            for el in child.iter():
                if len(el) == 0 and el is not child:
                    out.setdefault(_local(el.tag), el.text or "")
        elif name == "RenderingInfo":
            msg = child.find("{*}Message")
            if msg is not None and msg.text:
                out["Message"] = msg.text
    return out


def parse_xml(text: str) -> list[dict]:
    text = text.lstrip("﻿").strip()
    if not text.startswith("<Events") and text.count("<Event ") + text.count("<Event>") > 1:
        text = "<Events>" + re.sub(r"<\?xml[^>]*\?>", "", text) + "</Events>"
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise CheckError(f"not valid event XML ({e})") from None
    events = [root] if _local(root.tag) == "Event" else [e for e in root.iter() if _local(e.tag) == "Event"]
    return [_xml_event(e) for e in events]


def _flatten(obj, prefix="", out=None) -> dict:
    out = {} if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                _flatten(v, key, out)
            else:
                out[key] = v
                out.setdefault(str(k), v)  # Sigma names fields by their leaf name (CommandLine, EventID)
        # A second pass so leaf names inside nested objects are reachable even when a sibling shadows them.
        for k, v in obj.items():
            if isinstance(v, dict):
                for kk, vv in _flatten(v).items():
                    out.setdefault(kk.rsplit(".", 1)[-1], vv)
    return out


def _normalize(ev: dict) -> dict:
    flat = _flatten(ev)
    if "EventID" not in flat:
        for k in ("event_id", "EventId", "event.code", "winlog.event_id", "System.EventID", "Event.System.EventID"):
            if k in flat:
                flat["EventID"] = flat[k]
                break
    if isinstance(flat.get("EventID"), dict):
        flat["EventID"] = flat["EventID"].get("#text") or flat["EventID"].get("Value")
    if "Channel" not in flat and "winlog.channel" in flat:
        flat["Channel"] = flat["winlog.channel"]
    flat["__lower__"] = {str(k).lower(): v for k, v in flat.items() if k != "__lower__"}
    return flat


def parse_json(text: str) -> list[dict]:
    s = text.lstrip("﻿").strip()
    if not s:
        return []
    try:
        data = json.loads(s)
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict) and isinstance(data.get("events"), list):
            items = data["events"]
        elif isinstance(data, dict) and isinstance((data.get("hits") or {}).get("hits"), list):
            items = data["hits"]["hits"]  # an Elasticsearch search result
        else:
            items = [data]
    except ValueError:
        items = []
        for n, line in enumerate(s.splitlines(), 1):
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except ValueError:
                raise CheckError(f"line {n} is not JSON (expected one JSON object per line)") from None
    out = []
    for it in items:
        if isinstance(it, dict) and "_source" in it:
            it = it["_source"]
        if isinstance(it, dict):
            out.append(it)
    return out


def evtx_to_xml(path: str, runner=subprocess.run) -> str:
    """Read an .evtx file with Windows' own wevtutil (no extra library)."""
    if sys.platform != "win32" and runner is subprocess.run:
        raise CheckError("reading .evtx needs Windows (wevtutil). Export the events as XML or JSON instead")
    try:
        res = runner(["wevtutil", "qe", str(path), "/lf:true", "/f:xml", f"/c:{MAX_EVENTS}"],
                     capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except FileNotFoundError:
        raise CheckError("wevtutil was not found") from None
    except subprocess.TimeoutExpired:
        raise CheckError("reading the .evtx file took too long") from None
    if res.returncode != 0:
        raise CheckError(f"wevtutil could not read the file: {(res.stderr or res.stdout or '').strip()[:300]}")
    return res.stdout


def load_events(name: str, text: str) -> list[dict]:
    """Events from one sample file's text (XML or JSON; detected from the content)."""
    s = (text or "").lstrip("﻿").lstrip()
    if s.startswith("<"):
        events = parse_xml(s)
    else:
        events = parse_json(s)
    if not events:
        raise CheckError(f"{name}: no events found (expected Windows event XML or JSON)")
    return [_normalize(e) for e in events[:MAX_EVENTS]]


_SHOW = ("UtcTime", "TimeCreated", "@timestamp", "Computer", "EventID", "Image", "CommandLine", "ParentImage",
         "TargetFilename", "TargetObject", "DestinationIp", "QueryName", "ScriptBlockText", "TargetUserName")


def _summary(e: dict) -> dict:
    out = {}
    for k in _SHOW:
        v = _lookup(e, k)
        if v not in (None, ""):
            out[k] = str(v)[:400]
    if len(out) < 3:
        for k, v in e.items():
            if k != "__lower__" and "." not in k and v not in (None, "") and k not in out:
                out[k] = str(v)[:400]
            if len(out) >= 8:
                break
    return out


def test_rule(text: str, events: list[dict]) -> dict:
    """Run the rule over the events: counts, and up to MAX_MATCHES matched events with the selections hit."""
    try:
        rule = yaml.safe_load(text)
    except Exception as e:
        raise CheckError(f"the rule is not valid YAML ({(str(e).splitlines() or [''])[0]})") from None
    if not isinstance(rule, dict):
        raise CheckError("the rule is not a Sigma mapping")
    try:
        match = compile_rule(rule)
    except (re.error, ValueError) as e:
        raise CheckError(f"the rule cannot be evaluated: {e}") from None
    scoped = matched = 0
    hits = []
    for i, ev in enumerate(events):
        if not in_scope(rule, ev):
            continue
        scoped += 1
        ok, names = match(ev)
        if ok:
            matched += 1
            if len(hits) < MAX_MATCHES:
                hits.append({"index": i + 1, "selections": names, "fields": _summary(ev)})
    return {"checked": len(events), "in_scope": scoped, "matched": matched, "matches": hits,
            "truncated": matched > len(hits)}
