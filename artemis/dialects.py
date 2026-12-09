"""Render a detection AST into Kaspersky EDR / KATA / KEDR Expert 8.0, SIEM and EDR/XDR (CrowdStrike, Cortex, SentinelOne,
Microsoft Defender XDR) dialects, and Microsoft Sentinel KQL."""
import re

from artemis.detection_ast import And, Cond, Or, count_leaves, normalize

KATA7_MAX_CONDITIONS = 25


class RenderError(Exception):
    """Message is the user-facing reason the query could not be rendered."""


class LiteralCharError(RenderError):
    """A literal * or ? the dialect would read as a wildcard and cannot escape. compile_card names the target."""

    def __init__(self, char: str):
        self.char = char
        super().__init__(f"value contains a literal {char} (not expressible on this platform)")

    def for_target(self, label: str) -> str:
        return f"value contains a literal {self.char} (not expressible on {label})"


def _refuse_wildcard_chars(value: str):
    """KATA patterns treat * (and possibly ?) as wildcards with no documented escape: refuse, never widen."""
    for ch in ("*", "?"):
        if ch in value:
            raise LiteralCharError(ch)


def _render(node, field_map, leaf_fn, and_word=" AND ", or_word=" OR "):
    """Walk a normalized tree; leaf_fn(criterion, cond) renders one condition."""
    if isinstance(node, Cond):
        if node.field not in field_map:
            raise RenderError(f"field {node.field} not collected on this platform")
        return leaf_fn(field_map[node.field], node)
    if not node.children:
        raise RenderError("empty detection")
    joiner = and_word if isinstance(node, And) else or_word
    parts = []
    for child in node.children:
        text = _render(child, field_map, leaf_fn, and_word, or_word)
        if isinstance(child, (And, Or)) and type(child) is not type(node):
            text = f"({text})"
        parts.append(text)
    return joiner.join(parts)


def _kata7_leaf(criterion, cond):
    _refuse_wildcard_chars(cond.value)
    if "'" in cond.value:
        raise RenderError("value contains a quote character")
    pattern = {
        "eq": cond.value,
        "contains": f"*{cond.value}*",
        "startswith": f"{cond.value}*",
        "endswith": f"*{cond.value}",
    }[cond.op]
    return f"{criterion} {'!=' if cond.negate else '=='} '{pattern}'"


def render_kata7(node, field_map):
    node = normalize(node)
    if count_leaves(node) > KATA7_MAX_CONDITIONS:
        raise RenderError("exceeds 25 conditions (KATA 7.x limit)")
    return _render(node, field_map, _kata7_leaf)


_LEGACY_OPS = {"eq": "=", "contains": "CONTAINS", "startswith": "STARTS", "endswith": "ENDS"}


def _legacy_leaf(criterion, cond):
    _refuse_wildcard_chars(cond.value)
    if '"' in cond.value:
        raise RenderError("value contains a quote character")
    op = _LEGACY_OPS[cond.op]
    if cond.negate:
        op = "!=" if cond.op == "eq" else f"!{op}"
    return f'{criterion} {op} "{cond.value}"'


def render_kata_legacy(node, field_map):
    return _render(normalize(node), field_map, _legacy_leaf)


def _spl_leaf(field, cond):
    if "*" in cond.value:
        raise RenderError("value contains * (wildcard in SPL)")
    v = cond.value.replace("\\", "\\\\").replace('"', '\\"')
    pattern = {"eq": v, "contains": f"*{v}*", "startswith": f"{v}*", "endswith": f"*{v}"}[cond.op]
    return f'{"NOT " if cond.negate else ""}{field}="{pattern}"'


def render_spl(node, field_map):
    return _render(normalize(node), field_map, _spl_leaf)


def _aql_leaf(field, cond):
    if "%" in cond.value:
        raise RenderError("value contains % (wildcard in AQL LIKE)")
    v = cond.value.replace("'", "''")
    pattern = {"eq": v, "contains": f"%{v}%", "startswith": f"{v}%", "endswith": f"%{v}"}[cond.op]
    return f"{'NOT ' if cond.negate else ''}{field} ILIKE '{pattern}'"


def render_aql(node, field_map):
    return _render(normalize(node), field_map, _aql_leaf)


def _patterns(op, v):
    return {"eq": v, "contains": f"*{v}*", "startswith": f"{v}*", "endswith": f"*{v}"}[op]


_KQL_SPECIAL = set('\\():<>"*{}')
# Kibana grammar.peggy: Keyword = Space 'or'i Space / Space 'and'i Space / 'not'i Space, so an unquoted
# value ends at `not` + space anywhere (even inside a word) and at whitespace-delimited and/or.
# EscapedKeyword = '\\' ('or'|'and'|'not') lets us keep the value; quoting is not an option (`*` is literal).
_KQL_NOT = re.compile(r"(not)(?=\s)", re.IGNORECASE)
_KQL_AND_OR = re.compile(r"(?<!\S)(and|or)(?=\s)", re.IGNORECASE)


def _kql_leaf(field, cond):
    if "*" in cond.value:
        raise RenderError("value contains * (wildcard in KQL)")
    neg = "not " if cond.negate else ""
    if cond.op == "eq":
        v = cond.value.replace("\\", "\\\\").replace('"', '\\"')
        return f'{neg}{field} : "{v}"'
    v = "".join("\\" + ch if ch in _KQL_SPECIAL else ch for ch in cond.value)
    v = _KQL_AND_OR.sub(lambda m: "\\" + m.group(1), _KQL_NOT.sub(lambda m: "\\" + m.group(1), v))
    pattern = _patterns(cond.op, v)
    # Checked on the final pattern: a wildcard at an edge shields that edge's whitespace from the trim.
    if pattern != pattern.strip():
        raise RenderError("value cannot be expressed as an unquoted KQL value (edge whitespace)")
    return f"{neg}{field} : {pattern}"


def render_elastic_kql(node, field_map):
    return _render(normalize(node), field_map, _kql_leaf, " and ", " or ")


def _eql_leaf(field, cond):
    if "*" in cond.value or "?" in cond.value:
        raise RenderError("value contains a wildcard character (EQL)")
    v = cond.value.replace("\\", "\\\\").replace('"', '\\"')
    return f'{"not " if cond.negate else ""}{field} : "{_patterns(cond.op, v)}"'


def render_eql(node, field_map):
    return _render(normalize(node), field_map, _eql_leaf, " and ", " or ")


def _esql_leaf(field, cond):
    if "*" in cond.value or "?" in cond.value or '"""' in cond.value:
        raise RenderError("value contains a wildcard character (ES|QL)")
    if cond.op != "eq" and '"' in cond.value:
        raise RenderError("value contains a quote character (ES|QL LIKE)")
    neg = "NOT " if cond.negate else ""
    v = cond.value.lower().replace("\\", "\\\\")
    if cond.op == "eq":
        return f'{neg}TO_LOWER({field}) == "{v.replace(chr(34), chr(92) + chr(34))}"'
    return f'{neg}TO_LOWER({field}) LIKE """{_patterns(cond.op, v)}"""'


def render_esql(node, field_map):
    return _render(normalize(node), field_map, _esql_leaf)


def _ch_literal(text: str) -> str:
    """ClickHouse single-quoted string literal: \\ -> \\\\ and ' -> \\' (KEDR 8.0 help 264300 escapes ' as \\')."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _kedr8_leaf(field, cond):
    v = cond.value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = {"eq": v, "contains": f"%{v}%", "startswith": f"{v}%", "endswith": f"%{v}"}[cond.op]
    return f"{'NOT ' if cond.negate else ''}{field} ILIKE {_ch_literal(pattern)}"


def render_kedr8(node, field_map):
    """KEDR Expert 8.0 (on-prem) SQL WHERE conditions. The store is ClickHouse (OSMP/KUMA), so ClickHouse rules
    apply; the 8.0 help (264300) only says "put a backslash in front of a special character" (spec 9.2).

    Every condition is case-insensitive `ILIKE` (eq -> 'x', contains -> '%x%', startswith -> 'x%',
    endswith -> '%x'); negation is `NOT <field> ILIKE ...`. A value is escaped in two steps:
      1. LIKE pattern level: \\ -> \\\\, % -> \\%, _ -> \\_   (so they match literally, never as wildcards)
      2. string literal level: \\ -> \\\\, ' -> \\'      (applied to the whole pattern, wildcards included)
    Net effect in the SQL text: one data backslash is written as four, % as \\\\%, _ as \\\\_, ' as \\'.
    (ClickHouse LIKE docs: "to match against literal %, _ and \\ ... prefix them with a backslash ... backslashes
    in strings need to be quoted as well, so you would actually need to write \\\\%, \\\\_ and \\\\\\\\".)
    Examples (value -> contains condition):
      C:\\Windows  -> ProcessCmdline ILIKE '%C:\\\\\\\\Windows%'
      50%         -> ProcessCmdline ILIKE '%50\\\\%%'
      a_b         -> ProcessCmdline ILIKE '%a\\\\_b%'
      O'Brien     -> ProcessCmdline ILIKE '%O\\'Brien%'
    * and ? are not LIKE wildcards and stay as they are; Unicode and edge whitespace are kept byte for byte.
    Values are never widened. No condition-count limit is documented, so none is enforced."""
    return _render(normalize(node), field_map, _kedr8_leaf)


def kedr8_event_filter(values):
    """EventType filter for one event kind: a value or a list of values (plain string literals, case-sensitive).
    None or an empty list -> None (the kind is unmapped)."""
    if values is None:
        return None
    if isinstance(values, str):
        values = [values]
    if not values:
        return None
    if len(values) == 1:
        return f"EventType = {_ch_literal(values[0])}"
    return f"EventType IN ({', '.join(_ch_literal(x) for x in values)})"


# --- CrowdStrike Falcon: CrowdStrike Query Language (CQL, the LogScale/Humio syntax of Advanced Event Search) ---

_REGEX_META = set("\\^$.|?*+()[]{}/\"")  # " too: harmless in a regex, safe in the query bar
# Falcon stores these paths as \Device\HarddiskVolumeN\... rather than C:\..., so a leading drive letter is
# rendered as "drive letter or device volume" (an exact alternative, not a widening of the value).
FALCON_DEVICE_PATH_FIELDS = {"ImageFileName", "TargetFileName", "TargetImageFileName"}
_DRIVE = re.compile(r"^[A-Za-z]:\\")
_FALCON_DRIVE_RE = r"(?:[a-z]:|\\Device\\HarddiskVolume\d+)"


def _regex_escape(text: str) -> str:
    """Escape regex metacharacters and the `/` that closes a CQL regex literal."""
    return "".join("\\" + ch if ch in _REGEX_META else ch for ch in text)


# Falcon fields holding a file name without its path. A path suffix '\\x.exe' (endswith) is the exact name 'x.exe'
# there; any other value with a backslash cannot be matched against a bare name and is refused, never widened.
FALCON_BASENAME_FIELDS = {"ParentBaseFileName", "ContextBaseFileName"}


def _cql_leaf(field, cond):
    if "\n" in cond.value or "\r" in cond.value:
        raise RenderError("value cannot be expressed in a CQL regex (line break)")
    if field in FALCON_BASENAME_FIELDS and "\\" in cond.value:
        name = cond.value[1:]
        if cond.op != "endswith" or not cond.value.startswith("\\") or not name or "\\" in name:
            raise RenderError(f"value cannot be expressed on {field} (file name only, no path)")
        cond = Cond(cond.field, "eq", name, cond.negate)
    if field in FALCON_DEVICE_PATH_FIELDS and _DRIVE.match(cond.value):
        v = _FALCON_DRIVE_RE + _regex_escape(cond.value[2:])
    else:
        v = _regex_escape(cond.value)
    pattern = {"eq": f"^{v}$", "contains": v, "startswith": f"^{v}", "endswith": f"{v}$"}[cond.op]
    return f"{'not ' if cond.negate else ''}{field}=/{pattern}/i"


def render_cql(node, field_map):
    """CrowdStrike Falcon CQL (LogScale syntax). Plain `field=value` is case-sensitive in CQL, so every condition
    is a case-insensitive regex literal: eq -> /^x$/i, contains -> /x/i, startswith -> /^x/i, endswith -> /x$/i.
    Regex metacharacters and `/` are escaped, so values are matched literally; negation is `not field=/x/i`.
    CQL binds OR tighter than AND; the renderer always parenthesizes mixed nesting, so precedence never matters."""
    return _render(normalize(node), field_map, _cql_leaf, " and ", " or ")


# --- Palo Alto Cortex XDR: XQL ---

# Integer columns in xdr_data: compared as numbers, never as strings.
XQL_INT_FIELDS = {"action_remote_port", "action_local_port", "action_evtlog_event_id"}


def _xql_str(text: str) -> str:
    """XQL string literal. In "..." a backslash is a plain character (only \\" is an escape), so a value without
    a double quote and not ending in a backslash is written as is. Otherwise a triple-quoted string is used,
    where escapes are processed: \\ -> \\\\ and " -> \\"."""
    if '"' not in text and not text.endswith("\\"):
        return f'"{text}"'
    return '"""' + text.replace("\\", "\\\\").replace('"', '\\"') + '"""'


def _xql_leaf(field, cond):
    if field in XQL_INT_FIELDS:
        if cond.op != "eq" or not cond.value.isdigit():
            raise RenderError(f"value cannot be expressed on the numeric XQL field {field}")
        return f"{field} {'!=' if cond.negate else '='} {cond.value}"
    if "*" in cond.value:
        raise RenderError("value contains * (wildcard in XQL)")
    if cond.op == "eq":
        return f"{field} {'!=' if cond.negate else '='} {_xql_str(cond.value)}"
    if cond.op == "contains":
        return f"{field} {'not contains' if cond.negate else 'contains'} {_xql_str(cond.value)}"
    pattern = f"{cond.value}*" if cond.op == "startswith" else f"*{cond.value}"
    return f"{field} {'not in' if cond.negate else 'in'} ({_xql_str(pattern)})"


def render_xql(node, field_map):
    """Palo Alto Cortex XDR XQL `filter` conditions. Case-insensitivity comes from the target's
    `config case_sensitive = false` stage. eq -> `=`, contains -> `contains`, startswith/endswith -> `in ("x*")` /
    `in ("*x")` (XQL's documented wildcard form); negation uses `!=`, `not contains`, `not in`.
    A literal * is refused (it would be a wildcard); integer columns take whole numbers only."""
    return _render(normalize(node), field_map, _xql_leaf, " and ", " or ")


# --- SentinelOne Singularity: S1QL 2.0 (Deep Visibility / Event Search on the Singularity Data Lake) ---

# Number columns: compared as numbers (dst.port.number == 3389), never as strings.
S1QL_INT_FIELDS = {"dst.port.number", "src.port.number"}
_S1_REGEX_META = set("\\^$.|?*+()[]{}")


def _s1_str(text: str) -> str:
    """S1QL string literal: double-quoted, backslash and double quote escaped with a backslash."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _s1ql_leaf(field, cond):
    if "\n" in cond.value or "\r" in cond.value:
        raise RenderError("value cannot be expressed in S1QL (line break)")
    if field in S1QL_INT_FIELDS:
        if cond.op != "eq" or not cond.value.isdigit():
            raise RenderError(f"value cannot be expressed on the numeric S1QL field {field}")
        return f"{field} {'!=' if cond.negate else '=='} {cond.value}"
    if cond.op == "eq":
        text = f"{field} in:anycase ({_s1_str(cond.value)})"
    elif cond.op == "contains":
        text = f"{field} contains:anycase {_s1_str(cond.value)}"
    else:
        v = "".join("\\" + ch if ch in _S1_REGEX_META else ch for ch in cond.value)
        text = f"{field} matches {_s1_str('(?i)' + ('^' + v if cond.op == 'startswith' else v + '$'))}"
    return f"NOT ({text})" if cond.negate else text


def render_s1ql(node, field_map):
    """SentinelOne S1QL 2.0 conditions (dotted field names, e.g. tgt.process.cmdline). Every string match is
    case-insensitive: eq -> `in:anycase ("x")`, contains -> `contains:anycase "x"`, startswith / endswith ->
    `matches "(?i)^x"` / `matches "(?i)x$"` with regex metacharacters escaped, so the value is matched literally.
    Strings are double-quoted with \\ and \" escapes; negation is NOT (...); number columns take whole numbers."""
    return _render(normalize(node), field_map, _s1ql_leaf, " AND ", " OR ")


# --- Microsoft Defender XDR Advanced Hunting and Microsoft Sentinel: Kusto Query Language (KQL) ---

# Number columns: compared as numbers (RemotePort == 3389), never as strings.
KUSTO_INT_FIELDS = {"RemotePort", "LocalPort", "DstPortNumber", "SrcPortNumber", "EventID", "LogonType"}


def kusto_str(text: str) -> str:
    """Kusto verbatim string literal @"...": backslashes are literal (Windows paths stay readable) and a double
    quote is written twice. A verbatim literal cannot hold a line break, so one is refused."""
    if "\n" in text or "\r" in text:
        raise RenderError("value cannot be expressed in KQL (line break)")
    return '@"' + text.replace('"', '""') + '"'


def _kusto_leaf(field, cond):
    if field in KUSTO_INT_FIELDS:
        if cond.op != "eq" or not cond.value.isdigit():
            raise RenderError(f"value cannot be expressed on the numeric KQL column {field}")
        return f"{field} {'!=' if cond.negate else '=='} {cond.value}"
    op = {"eq": "=~", "contains": "contains", "startswith": "startswith", "endswith": "endswith"}[cond.op]
    if cond.negate:
        op = "!~" if cond.op == "eq" else "!" + op
    return f"{field} {op} {kusto_str(cond.value)}"


def render_kusto(node, field_map):
    """Kusto (KQL) `where` conditions for Defender XDR Advanced Hunting and Microsoft Sentinel. Every string
    operator used is case-insensitive: eq -> =~, contains, startswith, endswith; negation -> !~, !contains,
    !startswith, !endswith. Values are verbatim literals (@"C:\\Windows"), so nothing in them is a wildcard or
    an escape. Number columns take whole numbers only."""
    return _render(normalize(node), field_map, _kusto_leaf, " and ", " or ")


DIALECTS = {"kata7": render_kata7, "kata_legacy": render_kata_legacy,
            "spl": render_spl, "aql": render_aql, "elastic_kql": render_elastic_kql,
            "eql": render_eql, "esql": render_esql, "kedr8": render_kedr8,
            "cql": render_cql, "xql": render_xql, "s1ql": render_s1ql,
            "kusto": render_kusto}

# Dialects whose targets build their event filter from `event_types` values (Kaspersky targets with a template).
EVENT_FILTERS = {"kedr8": kedr8_event_filter}
