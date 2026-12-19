"""A rule quality score from fixed checks, with a suggested fix for each check that fails.

No AI: the same rule always gets the same score. Two kinds of input:
  * a Sigma rule (YAML text): metadata, ATT&CK tags, log source, how selective the detection is, exclusions;
  * a platform query (Splunk, KQL, AQL, ...), read back into Artemis' neutral tree by artemis.convert: event
    filter, how selective the conditions are, exclusions, leading wildcards.

Each check has a weight; the score is the share of the weight that passes, 0-100, with a grade.
"""
import re

import yaml

from artemis.detection_ast import And, Cond, Not, Or

GRADES = ((85, "Good"), (65, "Fair"), (0, "Weak"))
_TECH_TAG = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$", re.I)
_TACTIC_TAG = re.compile(r"^attack\.[a-z][a-z_-]+$", re.I)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_LEVELS = {"informational", "low", "medium", "high", "critical"}
_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
_BROAD_FIELDS = {"commandline", "image", "process.command_line", "process.image", "process.name", "targetfilename",
                 "file.path", "file.name", "parentimage", "parent.image"}
SHORT_VALUE = 4


def _check(out, cid, title, ok, weight, fix, detail=""):
    out.append({"id": cid, "title": title, "ok": bool(ok), "weight": weight, "fix": "" if ok else fix,
                "detail": detail})


def _result(checks):
    total = sum(c["weight"] for c in checks) or 1
    got = sum(c["weight"] for c in checks if c["ok"])
    score = round(100 * got / total)
    grade = next(g for limit, g in GRADES if score >= limit)
    fixes = [c["fix"] for c in sorted(checks, key=lambda c: -c["weight"]) if not c["ok"] and c["fix"]]
    return {"score": score, "grade": grade, "checks": checks, "fixes": fixes,
            "passed": sum(1 for c in checks if c["ok"]), "total": len(checks)}


# ------------------------------------------------------------------------------------------------- Sigma

def _sel_values(sel):
    """(field, modifiers, values) for each field of a selection (a mapping or a list of mappings / keywords)."""
    out = []
    if isinstance(sel, dict):
        for k, v in sel.items():
            name, *mods = str(k).split("|")
            vals = v if isinstance(v, list) else [v]
            out.append((name, [m.lower() for m in mods], [("" if x is None else str(x)) for x in vals]))
    elif isinstance(sel, list):
        for x in sel:
            if isinstance(x, dict):
                out += _sel_values(x)
            else:
                out.append(("", ["keyword"], [str(x)]))
    elif sel is not None:
        out.append(("", ["keyword"], [str(sel)]))
    return out


def sigma(text: str) -> dict:
    """Score a Sigma rule. Raises ValueError when the text is not a Sigma rule mapping."""
    try:
        rule = yaml.safe_load(text or "")
    except Exception as e:
        raise ValueError(f"YAML error: {str(e).splitlines()[0] if str(e) else type(e).__name__}") from None
    if not isinstance(rule, dict):
        raise ValueError("not a Sigma rule (expected a YAML mapping)")
    c = []
    title = str(rule.get("title") or "").strip()
    _check(c, "title", "Has a clear title", 10 <= len(title) <= 120, 4,
           "Give the rule a title of 10 to 120 characters that says what it detects.")
    _check(c, "id", "Has a UUID id", _UUID.match(str(rule.get("id") or "")), 3,
           "Add an id: a random UUID, so the rule can be tracked across versions.")
    desc = str(rule.get("description") or "").strip()
    _check(c, "description", "Explains what it detects and why", len(desc) >= 40, 5,
           "Write a description of at least a sentence: the behaviour, and why it is suspicious.")
    tags = [str(t) for t in rule.get("tags") or []]
    _check(c, "technique", "Tagged with an ATT&CK technique", any(_TECH_TAG.match(t) for t in tags), 8,
           "Add an ATT&CK technique tag such as attack.t1059.001.")
    _check(c, "tactic", "Tagged with an ATT&CK tactic",
           any(_TACTIC_TAG.match(t) and not _TECH_TAG.match(t) for t in tags), 2,
           "Add the tactic tag too, such as attack.execution.")
    _check(c, "level", "Has a severity level", str(rule.get("level") or "").lower() in _LEVELS, 4,
           "Set level to informational, low, medium, high or critical.")
    _check(c, "status", "Has a status", str(rule.get("status") or "").lower() in _STATUSES, 2,
           "Set status (experimental while you test it, then test or stable).")
    fps = rule.get("falsepositives")
    fps = [fps] if isinstance(fps, str) else [str(f) for f in fps or []]
    _check(c, "falsepositives", "Lists known false positives",
           fps and not all(f.strip().lower() in ("", "unknown", "none") for f in fps), 6,
           "List the legitimate activity that can match (admin tools, installers, backup agents), or say why there is none.")
    _check(c, "references", "Cites a reference", bool(rule.get("references")), 2,
           "Add a reference: the report, advisory or blog post the rule is based on.")
    ls = rule.get("logsource") if isinstance(rule.get("logsource"), dict) else {}
    _check(c, "logsource", "Names its log source (category or service, and product)",
           (ls.get("category") or ls.get("service")) and ls.get("product"), 8,
           "Set logsource category (or service) and product, so the rule runs on the right events only.")
    det = rule.get("detection") if isinstance(rule.get("detection"), dict) else {}
    cond = str(det.get("condition") or "")
    sels = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
    _check(c, "condition", "Has a detection condition", bool(cond) and bool(sels), 10,
           "Add a detection with at least one selection and a condition.")
    fields = [f for v in sels.values() for f in _sel_values(v)]
    keyword_only = bool(fields) and all(not f[0] for f in fields)
    _check(c, "fields", "Matches named fields, not bare keywords", fields and not keyword_only, 8,
           "Match named fields (CommandLine|contains, Image|endswith) instead of keywords searched everywhere.")
    short = [v for f, mods, vals in fields if any(m in ("contains", "startswith", "endswith") for m in mods)
             for v in vals if 0 < len(v.strip("*")) < SHORT_VALUE]
    _check(c, "short", "No very short contains values", not short, 8,
           f"Lengthen short values ({', '.join(repr(v) for v in short[:3])}): values under {SHORT_VALUE} "
           "characters match almost everything.", ", ".join(short[:5]))
    wild = [v for f, mods, vals in fields for v in vals if v.strip() in ("*", "**", "")]
    _check(c, "wildcard", "No value that is only a wildcard", not wild, 6,
           "Remove values that are only * or empty: they match every event.")
    regex = [f for f, mods, vals in fields if "re" in mods]
    _check(c, "regex", "Avoids regular expressions", not regex, 2,
           "Prefer contains / startswith / endswith over |re: regexes are slow and convert to fewer platforms.")
    narrow = any(f[0] and f[0].lower() not in _BROAD_FIELDS for f in fields) or \
        len([f for f in fields if f[0]]) >= 2
    _check(c, "selective", "Combines more than one field or a specific field", narrow, 6,
           "Add a second condition (the parent process, a path, a user) so one common value alone doesn't fire it.")
    has_filter = bool(re.search(r"\bnot\b", cond, re.I)) and any(k.lower().startswith(("filter", "fp", "exclu"))
                                                               for k in sels)
    _check(c, "filter", "Excludes known good activity (a filter)", has_filter, 6,
           "Add a filter selection for known good activity and use 'selection and not filter'.")
    broad = re.search(r"\b1 of \*|\ball of \*|\b1 of them\b", cond)
    _check(c, "condition_scope", "Condition names its selections", not broad or len(sels) <= 2, 3,
           "Name the selections in the condition instead of '1 of them' / '1 of *', so a new selection can't widen it.")
    return {"kind": "sigma", **_result(c)}


# ---------------------------------------------------------------------------------------- platform query

def _walk(node, negated=False):
    if isinstance(node, Cond):
        yield node, negated != node.negate
    elif isinstance(node, Not):
        yield from _walk(node.child, not negated)
    elif isinstance(node, (And, Or)):
        for ch in node.children:
            yield from _walk(ch, negated)


def _ors(node) -> int:
    if isinstance(node, Or):
        return 1 + sum(_ors(c) for c in node.children)
    if isinstance(node, And):
        return sum(_ors(c) for c in node.children)
    if isinstance(node, Not):
        return _ors(node.child)
    return 0


def query(parsed, text: str = "") -> dict:
    """Score a platform query already read by artemis.convert.parse_query (a Parsed)."""
    c = []
    conds = list(_walk(parsed.ast))
    pos = [n for n, neg in conds if not neg]
    neg = [n for n, neg in conds if neg]
    _check(c, "event", "Filters one event kind", bool(parsed.event), 12,
           "Add the event filter (for example EventCode=1 or the DeviceProcessEvents table) so the query reads one kind of event.")
    _check(c, "conditions", "Has at least two positive conditions", len(pos) >= 2, 10,
           "Add a second condition (the parent process, a path, a user) so one common value alone doesn't match.")
    short = [n.value for n in pos if n.op in ("contains", "startswith", "endswith") and 0 < len(n.value) < SHORT_VALUE]
    _check(c, "short", "No very short contains values", not short, 10,
           f"Lengthen short values ({', '.join(repr(v) for v in short[:3])}): under {SHORT_VALUE} characters they match almost everything.",
           ", ".join(short[:5]))
    loose = [n for n in pos if n.op == "contains" and n.field.split("|")[0] in ("process.image", "parent.image")]
    _check(c, "anchored", "Process names are anchored (endswith)", not loose, 6,
           "Match process paths with endswith \\name.exe instead of contains, which also matches other paths.")
    _check(c, "exclusions", "Excludes known good activity", bool(neg), 8,
           "Add exclusions (NOT ...) for known good parents, paths or users you see in the backtest.")
    _check(c, "branches", "Not too many OR branches", _ors(parsed.ast) <= 6, 4,
           "Split the query: many OR branches are hard to tune and to read.")
    _check(c, "notes", "Read exactly (no narrowing notes)", not parsed.notes, 3,
           "Check the notes under the query: part of it was read in a narrower way.")
    star = bool(re.search(r"\bindex\s*=\s*\*", text or ""))
    _check(c, "index", "Searches a named index or table", not star, 4,
           "Replace index=* with the index that holds these events: it is faster and quieter.")
    return {"kind": "query", **_result(c)}
