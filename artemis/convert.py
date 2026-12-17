"""Convert a query written for one target into every other target.

The query text is read back into the neutral detection tree (artemis.detection_ast) by a parser for the source
target's dialect, the source's field names are mapped back to Artemis' generic fields (content/versions/*.yaml, read
in reverse) and the tree is rendered for each destination by the same renderers the Techniques tab uses
(artemis.compiler.compile_card), so a converted query is exactly the query Artemis would have written there.

Rules:
  * Never widen. Anything that cannot be read exactly is refused with the reason and where it is: a wildcard in the
    middle of a value, a case-sensitive comparison (every Artemis query is case-insensitive), a regex beyond a
    literal value, an unknown field, a pipeline stage that filters or aggregates.
  * Narrowing is allowed and always reported in a note (a single-character wildcard read as the literal character,
    CrowdStrike's "any drive letter" read as C:, a loose event filter replaced by the full one).
  * The event kind comes from the query: its event filter (the target's template, or conditions such as
    EventCode=1 that the event filter of exactly one kind holds) or KATA's EventType condition. When it cannot be
    found the analyst picks it: a query is never converted without its event filter.

Parsed field names hold the generic field the source field means, plus any generic field holding the same value,
joined by "|" (Splunk Image is process.image and actor.image); resolve_fields() picks one per destination.
"""
import json
import re
from dataclasses import dataclass, field, replace
from types import SimpleNamespace

from artemis.compiler import compile_card
from artemis.detection_ast import And, Cond, Not, Or, normalize
from artemis.dialects import FALCON_BASENAME_FIELDS, FALCON_DEVICE_PATH_FIELDS
from artemis.versions import CLOUD_KINDS, OS_NAMES

MAX_TEXT = 200_000

# Which generic fields an event kind is about: used when a source field stands for several generic fields.
KIND_FAMILIES = {
    "process_start": ("process.", "parent.", "hash."),
    "file_change": ("file.", "hash."),
    "registry": ("registry.",),
    "network": ("net.",),
    "dns": ("dns.",),
    "winlog": ("winlog.",),
    "process_access": ("access.", "actor.", "process."),
    "injection": ("injection.", "access.", "actor.", "process."),
    "wmi": ("wmi.",),
    "pipe": ("pipe.",),
    "console_input": ("console.",),
    "script_scan": ("script.",),
}

EVENT_LABELS = {
    "cloud_api": "AWS CloudTrail", "signin": "Entra ID sign-in", "directory_audit": "Entra ID audit",
    "okta": "Okta System Log",
    "process_start": "Process start", "file_change": "File created or changed", "registry": "Registry change",
    "network": "Network connection", "dns": "DNS query", "winlog": "Windows event log",
    "process_access": "Process access", "injection": "Code injection", "wmi": "WMI activity",
    "pipe": "Named pipe", "console_input": "Console input", "script_scan": "Script content",
}

# When one source field stands for several generic fields, the one it really holds: first the fields of the
# event kind's family, then this order (a full path before a partial one, so a condition is never moved onto a
# field holding less: Splunk TargetObject is the full registry path, not the key alone).
MEANING_ORDER = ("registry.path", "process.image", "file.full_name", "process.name", "parent.image", "actor.image",
                 "file.name", "file.path", "registry.key", "net.remote_host", "net.url")
# Generic fields that hold the same value (vocabulary.yaml): either one may be rendered.
EQUIVALENT = ({"process.image", "actor.image"},)

WIDEN_MIDDLE = "a wildcard in the middle of a value can't be converted without widening the query"
MATCH_ANY = "the value matches anything (a lone wildcard): the condition can't be converted without widening"

# Special conditions the parsers produce. They may stand in an event filter; anywhere else they are refused.
CS = "cs"            # case-sensitive equality (AQL =, EQL ==, KQL ==, plain CQL field=value ...)
EXISTS = "exists"    # field exists / is not null / field : *
RAW_RE = "re"        # a regex that is not a literal value
SOURCE = "__source__"      # the table / dataset / EQL category the query reads
PLACEHOLDER = "__conditions__"
TRUE = "__true__"
_PLACEHOLDER_TOKEN = "__ARTEMIS_CONDITIONS__"

CS_HINTS = {
    "aql": "use ILIKE", "eql": "use : instead of ==", "esql": 'use TO_LOWER(field) == "value"',
    "kusto": "use =~ instead of ==", "cql": "use a regex with the i flag: field=/^value$/i",
    "s1ql": 'use in:anycase ("value")', "xql": "start the query with config case_sensitive = false",
    "kedr8": "use ILIKE",
}

# Fields that only choose where the platform searches (not what): dropped with a note.
SCOPE_FIELDS = {"spl": {"index"}}


class ParseError(ValueError):
    """The query can't be read exactly. `pos` is the offset in the pasted text (None: the whole query)."""

    def __init__(self, message: str, pos: int | None = None):
        super().__init__(message)
        self.pos = pos


@dataclass
class Parsed:
    ast: object                    # neutral tree, generic field names ("a|b" for fields holding the same value)
    event: str | None              # event kind, None when it could not be found
    detected: str                  # how the kind was found: "template", "filter", "eventtype", "chosen" or ""
    notes: list = field(default_factory=list)
    conditions: int = 0
    candidates: list = field(default_factory=list)   # kinds the event filter fits when it fits several
    os: str | None = None          # "linux" / "macos" when the query is for those endpoints, None for Windows


# ----------------------------------------------------------------------------- string and pattern helpers

def _wild(chunks):
    """Turn [(text, is_wildcard)] chunks into (op, value). Edge wildcards give contains/startswith/endswith."""
    chunks = [c for c in chunks if c[0] != "" or c[1]]
    lead = bool(chunks) and chunks[0][1]
    if lead:
        chunks = chunks[1:]
    trail = bool(chunks) and chunks[-1][1]
    if trail:
        chunks = chunks[:-1]
    if any(w for _, w in chunks):
        raise ParseError(WIDEN_MIDDLE)
    value = "".join(t for t, _ in chunks)
    if value == "":
        raise ParseError(MATCH_ANY)
    op = "contains" if lead and trail else "endswith" if lead else "startswith" if trail else "eq"
    return op, value


def _scan_pattern(text, wild="*", single="", escape=None, notes=None):
    """Split a wildcard pattern into chunks. `wild` chars are multi-character wildcards, `single` chars are
    single-character wildcards (read as the literal character, which narrows the query: noted),
    `escape` (a char or None) makes the next char literal."""
    out, buf, i = [], [], 0
    while i < len(text):
        ch = text[i]
        if escape and ch == escape and i + 1 < len(text):
            buf.append(text[i + 1])
            i += 2
            continue
        if ch in wild:
            if buf:
                out.append(("".join(buf), False))
                buf = []
            if not (out and out[-1][1]):
                out.append(("", True))
            i += 1
            continue
        if ch in single and notes is not None:
            note = f"The single-character wildcard {ch} was read as a literal {ch} (narrower, never wider)."
            if note not in notes:
                notes.append(note)
        buf.append(ch)
        i += 1
    if buf:
        out.append(("".join(buf), False))
    return out


def _pattern(text, **kw):
    return _wild(_scan_pattern(text, **kw))


def _is_lone_wild(text, wild="*"):
    return text != "" and all(ch in wild for ch in text)


def _unescape_quotes(body: str) -> str:
    """Undo the \\\\ and \\" escapes of a double-quoted literal; any other backslash is kept."""
    return re.sub(r'\\([\\"])', r"\1", body)


def _unescape_backslash(body: str, keep_unknown: bool = False) -> str:
    out, i = [], 0
    simple = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in "\\\"'":
                out.append(nxt)
            elif nxt in simple:
                out.append(simple[nxt])
            elif keep_unknown:
                out.append("\\" + nxt)
            else:
                out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


# ----------------------------------------------------------------------------- boolean grammar

_WS = re.compile(r"\s*")


class _Parser:
    """Recursive descent over boolean expressions: OR of ANDs of [NOT] (group | leaf). The dialect gives
    the leaf reader; and / or / not are read case-insensitively."""

    def __init__(self, text, leaf, *, implicit_and=False, strict_mix=False):
        self.s = text
        self.pos = 0
        self.leaf = leaf
        self.implicit_and = implicit_and
        self.strict_mix = strict_mix
        self.notes = []
        self._last_multi = False

    def ws(self):
        self.pos = _WS.match(self.s, self.pos).end()

    def peek(self, ch):
        self.ws()
        return self.s.startswith(ch, self.pos)

    def word(self, *words, need_space=False):
        self.ws()
        for w in words:
            m = re.compile(rf"{re.escape(w)}(?![\w.@:-])", re.IGNORECASE).match(self.s, self.pos)
            if m:
                rest = self.s[m.end():m.end() + 1]
                if need_space and rest not in ("(", "") and not rest.isspace():
                    continue
                self.pos = m.end()
                return True
        return False

    def fail(self, message, pos=None):
        raise ParseError(message, self.pos if pos is None else pos)

    def parse(self):
        self.ws()
        if self.pos >= len(self.s):
            self.fail("the query is empty")
        node = self.or_()
        self.ws()
        if self.pos < len(self.s):
            if self.s[self.pos] == "|":
                self.fail("this pipeline stage can't be converted: only stages that pick columns, sort or limit "
                          "can be left out")
            if self.s[self.pos] == ")":
                self.fail("unbalanced parenthesis")
            self.fail("couldn't read the query from here")
        return node

    def or_(self):
        start = self.pos
        parts = [self.and_()]
        multi_and = self._last_multi
        while self.word("or"):
            parts.append(self.and_())
            multi_and = multi_and or self._last_multi
        if len(parts) > 1 and multi_and and self.strict_mix:
            self.fail("AND and OR are mixed without parentheses: add parentheses so the precedence is explicit "
                      "(CrowdStrike binds OR tighter than AND)", start)
        self._last_multi = False
        return parts[0] if len(parts) == 1 else Or(tuple(parts))

    def _starts_operand(self):
        self.ws()
        if self.pos >= len(self.s) or self.s[self.pos] in ")|":
            return False
        save = self.pos
        try:
            return not self.word("or")
        finally:
            self.pos = save

    def and_(self):
        parts = [self.unary()]
        while True:
            if self.word("and"):
                parts.append(self.unary())
            elif self.implicit_and and self._starts_operand():
                parts.append(self.unary())
            else:
                break
        self._last_multi = len(parts) > 1
        return parts[0] if len(parts) == 1 else And(tuple(parts))

    def unary(self):
        if self.word("not", need_space=True):
            return Not(self.unary())
        if self.peek("("):
            self.pos += 1
            node = self.or_()
            if not self.peek(")"):
                self.fail("a closing parenthesis is missing")
            self.pos += 1
            self._last_multi = False
            return node
        self.ws()
        start = self.pos
        if start >= len(self.s):
            self.fail("the query ends where a condition was expected")
        if self.s.startswith(_PLACEHOLDER_TOKEN, start):
            self.pos += len(_PLACEHOLDER_TOKEN)
            return Cond(PLACEHOLDER, CS, "")
        try:
            node = self.leaf(self)
        except ParseError as e:
            if e.pos is None:
                e.pos = start
            raise
        if node is None:
            self.fail("couldn't read a condition here", start)
        return node


def _match(p, rx):
    m = rx.match(p.s, p.pos)
    if m:
        p.pos = m.end()
    return m


def _values(p, read_one, close=")"):
    """A parenthesized, comma-separated list of values (the opening parenthesis is already read)."""
    values = []
    while True:
        p.ws()
        v = read_one(p)
        if v is None:
            p.fail("expected a quoted value")
        values.append(v)
        if p.peek(","):
            p.pos += 1
            continue
        break
    if not p.peek(close):
        p.fail(f"expected {close}")
    p.pos += 1
    return values


def _values_or(field_name, op, values, negate):
    conds = tuple(Cond(field_name, op, v, negate) for v in values)
    if len(conds) == 1:
        return conds[0]
    return And(conds) if negate else Or(conds)


_NAME = r"[A-Za-z_@#][\w.@#-]*"
# A field, or one wrapped in a conversion function: string(destination.port), tostring(AdditionalFields.PipeName).
_IDENT = rf"(?:[A-Za-z_]\w*\(\s*{_NAME}\s*\)|{_NAME})"
_INT = re.compile(r"\d+")
_DQ = re.compile(r'"((?:[^"\\]|\\.)*)"')

# ----------------------------------------------------------------------------- KATA 7.x

_KATA7 = re.compile(rf"({_IDENT})\s*(==|!=|=)\s*'([^']*)'")


def _leaf_kata7(p):
    m = _match(p, _KATA7)
    if not m:
        return None
    op, value = _pattern(m.group(3), wild="*", single="?", notes=p.notes)
    return Cond(m.group(1), op, value, m.group(2) == "!=")


# ----------------------------------------------------------------------------- KATA 5.x / 6.x

_LEGACY = re.compile(rf'({_IDENT})\s*(!=|=|!?CONTAINS\b|!?STARTS\b|!?ENDS\b)\s*"([^"]*)"', re.IGNORECASE)
_LEGACY_OPS = {"=": "eq", "contains": "contains", "starts": "startswith", "ends": "endswith"}


def _leaf_kata_legacy(p):
    m = _match(p, _LEGACY)
    if not m:
        return None
    raw = m.group(2).lower()
    negate = raw.startswith("!")
    op = "eq" if raw in ("=", "!=") else _LEGACY_OPS[raw.lstrip("!")]
    if "*" in m.group(3) or "?" in m.group(3):
        p.fail("value contains * or ?, which KATA reads as wildcards: can't be converted without widening")
    if m.group(3) == "":
        p.fail("empty value")
    return Cond(m.group(1), op, m.group(3), negate)


# ----------------------------------------------------------------------------- Splunk SPL

_SPL = re.compile(rf'({_IDENT})\s*(!=|=)\s*(?:"((?:[^"\\]|\\.)*)"|([^\s()"=|]+))')


def _leaf_spl(p):
    start = p.pos
    m = _match(p, _SPL)
    if not m:
        return None
    if m.group(2) == "!=":
        p.fail("SPL field!=value also drops events without the field: write NOT field=value instead", start)
    raw = m.group(3) if m.group(3) is not None else m.group(4)
    # only \\ and \" are escapes in a quoted SPL value; * stays a wildcard
    text = _unescape_quotes(raw) if m.group(3) is not None else raw
    if _is_lone_wild(text):
        return Cond(m.group(1), EXISTS, "")
    op, value = _wild(_scan_pattern(text, wild="*"))
    return Cond(m.group(1), op, value)


# ----------------------------------------------------------------------------- QRadar AQL

_AQL_NAME = r'"(?:[^"]|"")+"|[A-Za-z_]\w*\(\s*[\w.]+\s*\)|[A-Za-z_][\w.]*'
_AQL = re.compile(rf"({_AQL_NAME})\s+(NOT\s+)?(ILIKE|LIKE)\s*'((?:[^']|'')*)'", re.IGNORECASE)
_AQL_EQ = re.compile(rf"({_AQL_NAME})\s*(=|!=|<>)\s*'((?:[^']|'')*)'")


def _leaf_aql(p):
    start = p.pos
    e = _match(p, _AQL_EQ)
    if e:
        return Cond(e.group(1), CS, e.group(3).replace("''", "'"), e.group(2) != "=")
    m = _match(p, _AQL)
    if not m:
        return None
    if m.group(3).upper() == "LIKE":
        p.fail("LIKE is case-sensitive in AQL; Artemis queries are case-insensitive, so converting it would widen "
               "the query: use ILIKE", start)
    op, v = _pattern(m.group(4).replace("''", "'"), wild="%", single="_", notes=p.notes)
    return Cond(m.group(1), op, v, bool(m.group(2)))


# ----------------------------------------------------------------------------- Elastic KQL

_EKQL = re.compile(rf'({_IDENT})\s*:\s*')
_EKQL_SPECIAL = set('\\():<>"{}')
_EKQL_STOP = re.compile(r"\s+(?:or|and)\s", re.IGNORECASE)
_EKQL_NOT = re.compile(r"not\s", re.IGNORECASE)


def _leaf_elastic_kql(p):
    """field : "value" (exact) or field : unquoted (wildcards * allowed, \\ escapes, spaces allowed, ends at
    a special character or at the keywords and / or / not, as Kibana's grammar reads it)."""
    m = _match(p, _EKQL)
    if not m:
        return None
    name = m.group(1)
    q = _match(p, _DQ)
    if q:
        value = _unescape_backslash(q.group(1))
        if value == "":
            p.fail("empty value")
        return Cond(name, "eq", value)
    if p.peek("("):
        p.pos += 1
        values = []
        while True:
            p.ws()
            q = _match(p, _DQ)
            if not q:
                p.fail('only quoted values are understood in a list: field : ("a" or "b")')
            values.append(_unescape_backslash(q.group(1)))
            if p.word("or"):
                continue
            break
        if not p.peek(")"):
            p.fail("expected )")
        p.pos += 1
        return _values_or(name, "eq", values, False)
    chunks, buf, i, s = [], [], p.pos, p.s
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            buf.append(s[i + 1])
            i += 2
            continue
        if ch in _EKQL_SPECIAL:
            break
        if ch.isspace() and _EKQL_STOP.match(s, i):
            break
        if (i == p.pos or s[i - 1].isspace()) and _EKQL_NOT.match(s, i):
            break
        if ch == "*":
            if buf:
                chunks.append(("".join(buf), False))
                buf = []
            if not (chunks and chunks[-1][1]):
                chunks.append(("", True))
        else:
            buf.append(ch)
        i += 1
    if buf:
        chunks.append(("".join(buf), False))
    p.pos = i
    # Kibana trims whitespace at the edges of an unquoted value (a wildcard at the edge shields it).
    if chunks and not chunks[0][1]:
        chunks[0] = (chunks[0][0].lstrip(), False)
    if chunks and not chunks[-1][1]:
        chunks[-1] = (chunks[-1][0].rstrip(), False)
    chunks = [c for c in chunks if c[0] or c[1]]
    if not chunks:
        p.fail("a value is missing")
    if all(w for _, w in chunks):
        return Cond(name, EXISTS, "")
    op, value = _wild(chunks)
    return Cond(name, op, value)


# ----------------------------------------------------------------------------- Elastic EQL

_EQL = re.compile(rf'({_IDENT})\s*(:|==|!=|like~|like|in~|in)\s*')
_EQL_NULL = re.compile(rf'({_IDENT})\s*(==|!=)\s*null\b')
_EQL_TRUE = re.compile(r"true\b")


def _dq_value(unescape):
    def read(p):
        m = _match(p, _DQ)
        return unescape(m.group(1)) if m else None
    return read


def _leaf_eql(p):
    start = p.pos
    if _match(p, _EQL_TRUE):
        return Cond(TRUE, CS, "")
    n = _match(p, _EQL_NULL)
    if n:
        return Cond(n.group(1), EXISTS, "", n.group(2) == "==")
    m = _match(p, _EQL)
    if not m:
        return None
    name, word = m.group(1), m.group(2)
    if word in ("in", "in~"):
        if not p.peek("("):
            p.fail("expected ( after in")
        p.pos += 1
        values = _values(p, _dq_value(_unescape_quotes))
        return _values_or(name, "eq" if word == "in~" else CS, values, False)
    q = _match(p, _DQ)
    if not q:
        num = _match(p, _INT)
        if num and word in ("==", "!="):
            return Cond(name, "eq", num.group(0), word == "!=")
        p.fail("expected a quoted value")
    value = _unescape_quotes(q.group(1))
    if word in ("==", "!="):
        return Cond(name, CS, value, word == "!=")
    if word == "like":
        p.fail("like is case-sensitive in EQL: use like~ or : so the query isn't widened", start)
    op, v = _pattern(value, wild="*", single="?", notes=p.notes)
    return Cond(name, op, v)


# ----------------------------------------------------------------------------- Elastic ES|QL

_ESQL = re.compile(rf'TO_LOWER\(\s*({_IDENT})\s*\)\s*(==|!=|LIKE)\s*(?:"""(.*?)"""|"((?:[^"\\]|\\.)*)")',
                   re.IGNORECASE | re.DOTALL)
_ESQL_PLAIN = re.compile(rf'({_IDENT})\s*(==|!=|LIKE|RLIKE)\s*(?:"""(.*?)"""|"((?:[^"\\]|\\.)*)")',
                         re.IGNORECASE | re.DOTALL)
_ESQL_IN = re.compile(rf"({_IDENT})\s+(NOT\s+)?IN\s*\(", re.IGNORECASE)
_ESQL_NULL = re.compile(rf"({_IDENT})\s+IS\s+(NOT\s+)?NULL\b", re.IGNORECASE)


def _leaf_esql(p):
    start = p.pos
    n = _match(p, _ESQL_NULL)
    if n:
        return Cond(n.group(1), EXISTS, "", not n.group(2))
    i = _match(p, _ESQL_IN)
    if i:
        values = _values(p, _dq_value(_unescape_backslash))
        return _values_or(i.group(1), CS, values, bool(i.group(2)))
    m = _match(p, _ESQL)
    if not m:
        m = _match(p, _ESQL_PLAIN)
        if not m:
            return None
        if m.group(2).upper() in ("LIKE", "RLIKE"):
            p.fail("ES|QL LIKE is case-sensitive: wrap the field in TO_LOWER() and use a lowercase pattern, as "
                   "Artemis does", start)
        lit = m.group(3) if m.group(3) is not None else _unescape_backslash(m.group(4))
        return Cond(m.group(1), CS, lit, m.group(2) == "!=")
    raw_lit = m.group(3) if m.group(3) is not None else _unescape_backslash(m.group(4))
    if raw_lit != raw_lit.lower():
        p.fail("the value has upper-case letters, so it never equals TO_LOWER(field): write it in lower case", start)
    word = m.group(2).upper()
    if word in ("==", "!="):
        if raw_lit == "":
            p.fail("empty value", start)
        return Cond(m.group(1), "eq", raw_lit, word == "!=")
    op, value = _pattern(raw_lit, wild="*", single="?", escape="\\", notes=p.notes)
    return Cond(m.group(1), op, value)


# ----------------------------------------------------------------------------- KEDR Expert 8.0 (ClickHouse)

_CH_STR = r"'((?:[^'\\]|\\.)*)'"
_KEDR8 = re.compile(rf"({_IDENT})\s+(NOT\s+)?(ILIKE|LIKE)\s*{_CH_STR}", re.IGNORECASE)
_KEDR8_EQ = re.compile(rf"({_IDENT})\s*(=|!=|<>)\s*{_CH_STR}")
_KEDR8_IN = re.compile(rf"({_IDENT})\s+(NOT\s+)?IN\s*\(", re.IGNORECASE)
_CH_LIT = re.compile(_CH_STR)


def _ch_value(p):
    m = _match(p, _CH_LIT)
    return _unescape_backslash(m.group(1), True) if m else None


def _leaf_kedr8(p):
    start = p.pos
    i = _match(p, _KEDR8_IN)
    if i:
        return _values_or(i.group(1), CS, _values(p, _ch_value), bool(i.group(2)))
    e = _match(p, _KEDR8_EQ)
    if e:
        return Cond(e.group(1), CS, _unescape_backslash(e.group(3), True), e.group(2) != "=")
    m = _match(p, _KEDR8)
    if not m:
        return None
    if m.group(3).upper() != "ILIKE":
        p.fail("LIKE is case-sensitive; use ILIKE so the query isn't widened", start)
    pattern = _unescape_backslash(m.group(4), keep_unknown=True)
    op, value = _pattern(pattern, wild="%", single="_", escape="\\", notes=p.notes)
    return Cond(m.group(1), op, value, bool(m.group(2)))


# ----------------------------------------------------------------------------- CrowdStrike CQL

_CQL = re.compile(rf"({_IDENT})\s*(!=|=)\s*")
_CQL_PLAIN = re.compile(r'"((?:[^"\\]|\\.)*)"|([^\s()"|=/]+)')
_CQL_DRIVE = r"(?:[a-z]:|\\Device\\HarddiskVolume\d+)"


def _read_regex(body: str, field_name: str, notes: list, allow_drive: bool):
    """A regex that is a literal value with optional ^ and $ anchors -> (op, value). Raises ParseError."""
    lead_anchor = body.startswith("^")
    if lead_anchor:
        body = body[1:]
    drive = False
    if allow_drive and body.startswith(_CQL_DRIVE):
        body = body[len(_CQL_DRIVE):]
        drive = True
    trail_anchor = body.endswith("$") and not body.endswith("\\$")
    if trail_anchor:
        body = body[:-1]
    if body.startswith(".*"):
        lead_anchor = False
        body = body[2:]
    if body.endswith(".*") and not body.endswith("\\.*"):
        trail_anchor = False
        body = body[:-2]
    out, i = [], 0
    while i < len(body):
        ch = body[i]
        if ch == "\\":
            if i + 1 >= len(body):
                raise ParseError("the regex ends with a lone backslash")
            nxt = body[i + 1]
            if nxt.isalnum():
                raise ParseError(f"the regex class \\{nxt} can't be converted without widening the query")
            out.append(nxt)
            i += 2
            continue
        if ch in "^$.|?*+()[]{}":
            raise ParseError("the regex has operators beyond a literal value (" + ch + "): it can't be converted "
                             "without widening the query")
        out.append(ch)
        i += 1
    value = "".join(out)
    if drive:
        value = "C:" + value
        note = (f"{field_name}: the query matched any drive letter; it was converted for C: (narrower). "
                "Edit the drive letter if needed.")
        if note not in notes:
            notes.append(note)
    if value == "":
        raise ParseError(MATCH_ANY)
    op = {(True, True): "eq", (True, False): "startswith", (False, True): "endswith",
          (False, False): "contains"}[(lead_anchor or drive, trail_anchor)]
    return op, value


def _leaf_cql(p):
    start = p.pos
    m = _match(p, _CQL)
    if not m:
        return None
    name, negate = m.group(1), m.group(2) == "!="
    if not p.s.startswith("/", p.pos):
        v = _match(p, _CQL_PLAIN)
        if not v:
            p.fail("expected a value")
        value = _unescape_quotes(v.group(1)) if v.group(1) is not None else v.group(2)
        if _is_lone_wild(value):
            return Cond(name, EXISTS, "", negate)
        return Cond(name, CS, value, negate)
    j = p.pos + 1
    while j < len(p.s) and p.s[j] != "/":
        j += 2 if p.s[j] == "\\" else 1
    if j >= len(p.s):
        p.fail("the regex is not closed with /", start)
    body = p.s[p.pos + 1:j]
    flags = re.compile(r"[a-zA-Z]*").match(p.s, j + 1)
    p.pos = flags.end()
    if "i" not in flags.group(0):
        return Cond(name, RAW_RE, f"/{body}/{flags.group(0)}", negate)
    try:
        op, value = _read_regex(body, name, p.notes, allow_drive=name in FALCON_DEVICE_PATH_FIELDS)
    except ParseError as e:
        raise ParseError(str(e), start)
    if name in FALCON_BASENAME_FIELDS and op == "eq" and "\\" not in value:
        op, value = "endswith", "\\" + value   # a bare file name is the end of a path
    return Cond(name, op, value, negate)


# ----------------------------------------------------------------------------- Cortex XQL

_XQL = re.compile(rf"({_IDENT})\s*(=|!=|not\s+contains|contains|not\s+in|in|~=|incidr)\s*", re.IGNORECASE)
_XQL_LIT = re.compile(r'"""((?:[^"\\]|\\.|"(?!""))*)"""|"([^"]*)"', re.DOTALL)
_XQL_ENUM = re.compile(r"ENUM\.\w+|null\b|true\b|false\b")


def _xql_value(p):
    m = _match(p, _XQL_LIT)
    if not m:
        return None
    return _unescape_backslash(m.group(1)) if m.group(1) is not None else m.group(2)


def _leaf_xql(p):
    start = p.pos
    m = _match(p, _XQL)
    if not m:
        return None
    word = re.sub(r"\s+", " ", m.group(2).lower())
    name = m.group(1)
    if word in ("~=", "incidr"):
        p.fail(f"the XQL {word} operator can't be converted without widening the query", start)
    if word in ("in", "not in"):
        if not p.peek("("):
            p.fail("expected ( after in")
        p.pos += 1
        conds = []
        for v in _values(p, _xql_value):
            op, value = _pattern(v, wild="*")
            conds.append(Cond(name, op, value, word == "not in"))
        if len(conds) == 1:
            return conds[0]
        return And(tuple(conds)) if word == "not in" else Or(tuple(conds))
    if word in ("=", "!="):
        num = _match(p, _INT)
        if num:
            return Cond(name, "eq", num.group(0), word == "!=")
        enum = _match(p, _XQL_ENUM)
        if enum:
            if enum.group(0) == "null":
                return Cond(name, EXISTS, "", word == "=")
            return Cond(name, CS, enum.group(0), word == "!=")
    v = _xql_value(p)
    if v is None:
        p.fail("expected a quoted value")
    if "*" in v:
        p.fail("value contains *, a wildcard in XQL: can't be converted without widening")
    if v == "":
        p.fail("empty value")
    if word in ("=", "!="):
        return Cond(name, "eq", v, word == "!=")
    return Cond(name, "contains", v, word == "not contains")


# ----------------------------------------------------------------------------- SentinelOne S1QL

_S1 = re.compile(rf"({_IDENT})\s*(in:anycase|contains:anycase|matches|==|!=|in:matchcase|in|contains:matchcase"
                 rf"|contains|regexp)\s*", re.IGNORECASE)


def _s1_lit(p):
    m = _match(p, _DQ)
    return _unescape_backslash(m.group(1)) if m else None


def _leaf_s1ql(p):
    start = p.pos
    m = _match(p, _S1)
    if not m:
        return None
    name, word = m.group(1), m.group(2).lower()
    if word in ("==", "!="):
        num = _match(p, _INT)
        if num:
            return Cond(name, "eq", num.group(0), word == "!=")
        value = _s1_lit(p)
        if value is None:
            p.fail("expected a quoted value")
        return Cond(name, CS, value, word == "!=")
    if word in ("in", "in:matchcase"):
        if not p.peek("("):
            p.fail("expected ( after " + word)
        p.pos += 1
        return _values_or(name, CS, _values(p, _s1_lit), False)
    if word in ("contains", "contains:matchcase", "regexp"):
        p.fail(f"{word} is case-sensitive in S1QL: use contains:anycase so the query isn't widened", start)
    if word == "in:anycase":
        if not p.peek("("):
            p.fail("expected ( after in:anycase")
        p.pos += 1
        values = _values(p, _s1_lit)
        if any(v == "" for v in values):
            p.fail("empty value")
        return _values_or(name, "eq", values, False)
    value = _s1_lit(p)
    if value is None:
        p.fail("expected a quoted value")
    if word == "contains:anycase":
        if value == "":
            p.fail("empty value")
        return Cond(name, "contains", value)
    # matches: a regex; Artemis writes "(?i)^x" / "(?i)x$"
    if not value.startswith("(?i)"):
        return Cond(name, RAW_RE, value)
    try:
        op, v = _read_regex(value[4:], name, p.notes, allow_drive=False)
    except ParseError as e:
        raise ParseError(str(e), start)
    return Cond(name, op, v)


# ----------------------------------------------------------------------------- Kusto (Defender XDR, Sentinel)

_KUSTO_OPS = ("!startswith_cs", "!endswith_cs", "!contains_cs", "startswith_cs", "endswith_cs", "contains_cs",
              "!startswith", "!endswith", "!contains", "startswith", "endswith", "contains", "!has_cs", "!has",
              "has_cs", "has_any", "has_all", "has", "!in~", "in~", "!in", "in", "=~", "!~", "==", "!=",
              "matches regex")
_KUSTO = re.compile(rf"({_IDENT})\s*(" + "|".join(re.escape(o) for o in _KUSTO_OPS) + r")(?![\w~=])\s*")
_KUSTO_LIT = re.compile(r'''@"((?:[^"]|"")*)"|@'((?:[^']|'')*)'|"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)\'''')
_KUSTO_MAP = {"=~": ("eq", False), "!~": ("eq", True), "contains": ("contains", False),
              "!contains": ("contains", True), "startswith": ("startswith", False),
              "!startswith": ("startswith", True), "endswith": ("endswith", False), "!endswith": ("endswith", True)}
_KUSTO_EMPTY = re.compile(rf"(isnotempty|isempty|isnotnull|isnull)\(\s*({_IDENT})\s*\)", re.IGNORECASE)


def _kusto_value(p):
    m = _match(p, _KUSTO_LIT)
    if not m:
        return None
    if m.group(1) is not None:
        return m.group(1).replace('""', '"')
    if m.group(2) is not None:
        return m.group(2).replace("''", "'")
    return _unescape_backslash(m.group(3) if m.group(3) is not None else m.group(4))


def _leaf_kusto(p):
    start = p.pos
    e = _match(p, _KUSTO_EMPTY)
    if e:
        return Cond(e.group(2), EXISTS, "", e.group(1).lower() in ("isempty", "isnull"))
    m = _match(p, _KUSTO)
    if not m:
        return None
    name, op = m.group(1), m.group(2)
    if op in ("==", "!="):
        num = _match(p, _INT)
        if num:
            return Cond(name, "eq", num.group(0), op == "!=")
        v = _kusto_value(p)
        if v is None:
            p.fail("expected a quoted value")
        return Cond(name, CS, v, op == "!=")
    if op in ("in~", "!in~", "in", "!in"):
        if not p.peek("("):
            p.fail("expected ( after " + op)
        p.pos += 1
        values = _values(p, _kusto_value)
        if any(v == "" for v in values):
            p.fail("empty value")
        return _values_or(name, "eq" if op.endswith("~") else CS, values, op.startswith("!"))
    if op not in _KUSTO_MAP:
        why = ("is case-sensitive" if op.endswith("_cs") else
               "matches whole terms, not substrings" if "has" in op else "is a regex")
        p.fail(f"the KQL operator {op} {why}: it can't be converted exactly", start)
    v = _kusto_value(p)
    if v is None:
        p.fail("expected a quoted value")
    if v == "":
        p.fail("empty value")
    kind, neg = _KUSTO_MAP[op]
    return Cond(name, kind, v, neg)


# ----------------------------------------------------------------------------- dialect table

DIALECT_PARSERS = {
    "kata7": dict(leaf=_leaf_kata7),
    "kata_legacy": dict(leaf=_leaf_kata_legacy),
    "spl": dict(leaf=_leaf_spl, implicit_and=True),
    "aql": dict(leaf=_leaf_aql),
    "elastic_kql": dict(leaf=_leaf_elastic_kql),
    "eql": dict(leaf=_leaf_eql),
    "esql": dict(leaf=_leaf_esql),
    "kedr8": dict(leaf=_leaf_kedr8),
    "cql": dict(leaf=_leaf_cql, implicit_and=True, strict_mix=True),
    "xql": dict(leaf=_leaf_xql),
    "s1ql": dict(leaf=_leaf_s1ql),
    "kusto": dict(leaf=_leaf_kusto),
}


def parse_conditions(text: str, dialect: str):
    """(tree with the target's own field names, notes). Raises ParseError."""
    spec = DIALECT_PARSERS.get(dialect)
    if spec is None:
        raise ParseError(f"no parser for the {dialect} dialect")
    p = _Parser(text, spec["leaf"], implicit_and=spec.get("implicit_and", False),
                strict_mix=spec.get("strict_mix", False))
    node = p.parse()
    return node, p.notes


# ----------------------------------------------------------------------------- pipelines

def _split_pipes(text: str, slash_regex: bool = False):
    """[(stage text, offset)] split at top-level | (outside quotes, parentheses and CQL /regex/ literals)."""
    out, depth, i, start, quote = [], 0, 0, 0, None
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            if quote == '"""':
                if text.startswith('"""', i):
                    quote = None
                    i += 3
                    continue
            elif ch == "\\":
                i += 2
                continue
            elif ch == quote:
                quote = None
            i += 1
            continue
        if text.startswith('"""', i):
            quote = '"""'
            i += 3
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "/" and slash_regex and re.search(r"[=~]\s*$", text[start:i]):
            quote = "/"
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "|" and depth == 0:
            out.append((text[start:i], start))
            start = i + 1
        i += 1
    out.append((text[start:], start))
    return out


def _stage(text: str, off: int):
    """(command word lower-cased, rest of the stage, offset of the rest)."""
    m = re.compile(r"\s*([A-Za-z_][\w-]*)").match(text)
    if not m:
        return "", text, off
    return m.group(1).lower(), text[m.end():], off + m.end()


# Stages that only pick columns, rename, sort, cap the number of rows or remove duplicates: left out.
_PASS = {
    "spl": {"table", "fields", "sort", "head", "tail", "rename", "dedup", "reverse"},
    "cql": {"table", "select", "head", "tail", "sort", "rename"},
    "xql": {"fields", "limit", "sort", "dedup"},
    "kusto": {"project", "project-away", "project-keep", "project-reorder", "project-rename", "take", "limit",
              "sort", "order", "extend", "distinct"},
    "esql": {"keep", "limit", "sort", "drop", "rename"},
    "s1ql": {"columns", "limit", "sort"},
    "eql": {"head", "tail"},
}


def _balanced(text: str) -> bool:
    depth, quote = 0, None
    for ch in text:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
    return depth == 0 and quote is None


def _check_stages(stages, dialect):
    for s, o in stages:
        cmd, _, _ = _stage(s, o)
        if cmd not in _PASS[dialect]:
            raise ParseError(f"the | {cmd or s.strip()[:20]} stage can't be converted (it changes what the query "
                             "returns)", o)


def _read_pipeline(text: str, dialect: str):
    """Split a pasted query into its conditions: [(condition text, offset)], the source it reads (a table,
    dataset or EQL category, or None) and notes. Raises ParseError for a stage that would change what matches."""
    notes = []
    if dialect in ("aql", "kedr8"):
        m = re.compile(r"\s*SELECT\b.*?\bFROM\s+`?\w+`?\s+WHERE\b", re.IGNORECASE | re.DOTALL).match(text)
        if not m:
            if re.match(r"\s*SELECT\b", text, re.IGNORECASE):
                raise ParseError("only SELECT ... FROM events WHERE ... queries can be converted", 0)
            return [(text, 0)], None, notes
        body, off = text[m.end():], m.end()
        tail = re.compile(r"\s+(LAST\s+\d+\s+\w+|START\s+.*|STOP\s+.*|ORDER\s+BY\s+.*|LIMIT\s+\d+|GROUP\s+BY\s+.*"
                          r"|HAVING\s+.*)\s*\Z", re.IGNORECASE | re.DOTALL)
        while True:
            t = tail.search(body)
            if not t or not _balanced(body[:t.start()]):
                break
            if re.match(r"\s+(GROUP|HAVING)", t.group(0), re.IGNORECASE):
                raise ParseError("GROUP BY / HAVING aggregates events: it can't be converted", off + t.start())
            body = body[:t.start()]
        return [(body, off)], None, notes
    if dialect in ("kata7", "kata_legacy", "elastic_kql"):
        return [(text, 0)], None, notes
    if dialect == "eql":
        if re.match(r"\s*(sequence|sample)\b", text, re.IGNORECASE):
            raise ParseError("EQL sequences and samples can't be converted", 0)
        m = re.compile(r"\s*(any|process|file|registry|network|library|driver|dns)\s+where\s+", re.IGNORECASE
                       ).match(text)
        source, off = (m.group(1).lower(), m.end()) if m else (None, 0)
        stages = [(s, o + off) for s, o in _split_pipes(text[off:])]
        _check_stages(stages[1:], "eql")
        return [stages[0]], source, notes
    stages = _split_pipes(text, slash_regex=dialect == "cql")
    first, first_off = stages[0]
    rest = stages[1:]
    if dialect == "spl":
        cmd, body, boff = _stage(first, first_off)
        conds = [(body, boff) if cmd == "search" else (first, first_off)]
        for s, o in rest:
            cmd, body, boff = _stage(s, o)
            if cmd == "search":
                conds.append((body, boff))
            else:
                _check_stages([(s, o)], "spl")
        return conds, None, notes
    if dialect in ("cql", "s1ql"):
        _check_stages(rest, dialect)
        return [(first, first_off)], None, notes
    if dialect == "xql":
        if len(stages) == 1 and not re.match(r"\s*(config|dataset|preset|filter)\b", first, re.IGNORECASE):
            notes.append("XQL conditions were read as case-insensitive (config case_sensitive = false), as "
                         "Artemis writes them.")
            return [(first, first_off)], None, notes
        insensitive, source, conds = False, None, []
        for s, o in stages:
            cmd, body, boff = _stage(s, o)
            if cmd == "config":
                if not re.fullmatch(r"\s*case_sensitive\s*=\s*false\s*", body, re.IGNORECASE):
                    raise ParseError("this config stage can't be converted", o)
                insensitive = True
            elif cmd in ("dataset", "preset"):
                d = re.fullmatch(r"\s*=\s*([\w.-]+)\s*", body)
                if not d:
                    raise ParseError(f"couldn't read the {cmd}", o)
                source = d.group(1).lower()
            elif cmd == "filter":
                conds.append((body, boff))
            else:
                _check_stages([(s, o)], "xql")
        if conds and not insensitive:
            raise ParseError("XQL compares strings case-sensitively unless the query starts with "
                             "config case_sensitive = false: converting it would widen the query", 0)
        return conds, source, notes
    if dialect == "kusto":
        head = first.strip()
        if not re.fullmatch(r"[A-Za-z_]\w*(?:\(\s*\))?", head):
            if rest:
                raise ParseError("couldn't read the table name", first_off)
            return [(first, first_off)], None, notes
        conds = []
        for s, o in rest:
            cmd, body, boff = _stage(s, o)
            if cmd in ("where", "filter"):
                conds.append((body, boff))
            else:
                _check_stages([(s, o)], "kusto")
        return conds, re.sub(r"\(\s*\)$", "", head).lower(), notes
    if dialect == "esql":
        if not re.match(r"\s*FROM\b", first, re.IGNORECASE):
            if rest:
                raise ParseError("couldn't read the query: an ES|QL query starts with FROM", first_off)
            return [(first, first_off)], None, notes
        conds = []
        for s, o in rest:
            cmd, body, boff = _stage(s, o)
            if cmd == "where":
                conds.append((body, boff))
            else:
                _check_stages([(s, o)], "esql")
        return conds, None, notes
    return [(text, 0)], None, notes


def _parse_text(text: str, dialect: str):
    """The whole pasted text -> (tree with the target's field names, notes). Conditions of several stages are
    ANDed; the source (table / dataset / category) becomes a SOURCE condition."""
    pieces, source, notes = _read_pipeline(text, dialect)
    parts = []
    if source:
        parts.append(Cond(SOURCE, CS, source))
    for body, off in pieces:
        if not body.strip():
            continue
        try:
            tree, n = parse_conditions(body, dialect)
        except ParseError as e:
            raise ParseError(str(e), None if e.pos is None else e.pos + off)
        parts.append(tree)
        notes.extend(x for x in n if x not in notes)
    if not parts:
        raise ParseError("the query has no conditions")
    return (parts[0] if len(parts) == 1 else And(tuple(parts))), notes


# ----------------------------------------------------------------------------- event kinds

def _flex(text: str) -> str:
    """A regex for `text` where any run of whitespace matches any run (or none, next to punctuation)."""
    out = []
    for part in re.split(r"(\s+)", text):
        if part:
            out.append(r"\s*" if part.isspace() else re.escape(part))
    return "".join(out)


def template_variants(version, os_hint: str | None = None):
    """[(event kind, os, template, event filter)] the target writes: the default template and filters, a kind's
    own template (cloud logs), and each Linux / macOS variant. With `os_hint`, that OS's variants come first."""
    out = []
    base_tpl = version.query_template
    for kind, flt in (version.event_filters or {}).items():
        if flt and (version.query_templates.get(kind) or base_tpl):
            out.append((kind, None, version.query_templates.get(kind) or base_tpl, flt))
    for os_name, entry in (getattr(version, "os_targets", None) or {}).items():
        entry = entry or {}
        filters = entry.get("event_filters") or version.event_filters or {}
        for kind, flt in filters.items():
            if kind in CLOUD_KINDS:
                continue
            tpl = entry.get("query_template") or version.query_templates.get(kind) or base_tpl
            if flt and tpl:
                out.append((kind, os_name, tpl, flt))
    if os_hint:
        out.sort(key=lambda v: v[1] != os_hint)
    return out


def split_template(text: str, version, os_hint: str | None = None):
    """[(event kind, conditions text, offset of the conditions, os)] for every template variant of `version`
    whose filled-in template matches the whole text, longest template first (an OS-specific one before the
    generic one it extends). [] when none matches."""
    found = []
    seen = set()
    for i, (kind, os_name, tpl, flt) in enumerate(template_variants(version, os_hint)):
        if "{conditions}" not in tpl:
            continue
        before, after = tpl.split("{conditions}", 1)
        head = before.replace("{event_filter}", flt)
        tail = after.replace("{event_filter}", flt)
        rx = re.compile(r"\s*" + _flex(head) + r"\s*(.*?)\s*" + _flex(tail) + r"\s*\Z", re.DOTALL)
        m = rx.match(text)
        if m and (kind, os_name) not in seen:
            seen.add((kind, os_name))
            found.append((len(head) + len(tail), i, kind, m.group(1), m.start(1), os_name))
    found.sort(key=lambda x: (-x[0], x[1]))
    return [(k, c, off, o) for _, _, k, c, off, o in found]


def _items(node):
    n = normalize(node)
    return list(n.children) if isinstance(n, And) else [n]


def _key(node) -> str:
    """A comparable form of a condition or a group: fields compared loosely, values case-insensitively."""
    def walk(n):
        if isinstance(n, Cond):
            return ["c", _field_key(n.field), n.op, n.value.lower(), n.negate]
        if isinstance(n, Not):
            return ["not", walk(n.child)]
        kids = sorted(json.dumps(walk(c)) for c in n.children)
        return ["and" if isinstance(n, And) else "or", kids]
    return json.dumps(walk(normalize(node)))


def _or_keys(node):
    if isinstance(node, Or) and all(isinstance(c, Cond) for c in node.children):
        return {_key(c) for c in node.children}
    if isinstance(node, Cond):
        return {_key(node)}
    return None


def _implied(item, filter_items) -> bool:
    """Does the event filter (a list of ANDed items) imply `item`? Identical items, or an OR of conditions
    that holds every alternative the filter allows."""
    k = _key(item)
    if any(_key(f) == k for f in filter_items):
        return True
    mine = _or_keys(item)
    if mine is None:
        return False
    return any((theirs := _or_keys(f)) and theirs <= mine for f in filter_items)


_FILTER_CACHE: dict = {}


def kind_filters(version) -> dict:
    """{kind: [ANDed items of the kind's event filter, the template's fixed conditions included]} for every kind
    whose filter Artemis can read. KATA: the EventType condition."""
    cache_key = (version.id, version.dialect, version.query_template,
                 json.dumps(version.event_filters, sort_keys=True, default=str),
                 json.dumps(version.query_templates, sort_keys=True, default=str),
                 json.dumps(version.event_types, sort_keys=True, default=str))
    if cache_key in _FILTER_CACHE:
        return _FILTER_CACHE[cache_key]
    out = {}
    if version.group == "kaspersky" and not version.query_template:
        for kind, value in (version.event_types or {}).items():
            if isinstance(value, str) and value:
                out[kind] = [Cond("EventType", "eq", value)]
    else:
        scope = SCOPE_FIELDS.get(version.dialect, set())
        for kind, flt in (version.event_filters or {}).items():
            if not flt:
                continue
            tpl = version.query_templates.get(kind) or version.query_template or "{event_filter} and {conditions}"
            text = tpl.replace("{event_filter}", flt).replace("{conditions}", _PLACEHOLDER_TOKEN)
            try:
                tree, _ = _parse_text(text, version.dialect)
            except ParseError:
                continue
            items = [i for i in _items(tree) if not (isinstance(i, Cond) and
                                                     (i.field == PLACEHOLDER or i.field.lower() in scope))]
            if items:
                out[kind] = items
    _FILTER_CACHE[cache_key] = out
    return out


def _describe(node) -> str:
    def walk(n):
        if isinstance(n, Cond):
            if n.field == SOURCE:
                return n.value
            if n.field == TRUE:
                return "true"
            if n.op == EXISTS:
                return f"{_shown(n.field)}{'!=' if n.negate else '='}*"
            pat = {"contains": "*{}*", "startswith": "{}*", "endswith": "*{}"}.get(n.op, "{}")
            return f"{_shown(n.field)}{'!=' if n.negate else '='}{pat.format(n.value)}"
        if isinstance(n, Not):
            return "not " + walk(n.child)
        word = " and " if isinstance(n, And) else " or "
        return "(" + word.join(walk(c) for c in n.children) + ")"
    return walk(node)


def _rebuild(items):
    return items[0] if len(items) == 1 else And(tuple(items))


def _detect_kind(tree, version, chosen):
    """(kind, tree without the event filter's conditions, how, notes, candidate kinds). The kind whose event
    filter implies the most top-level conditions of the query wins; those conditions are taken out (the
    destination writes its own event filter). Ties are settled by the analyst's choice."""
    notes = []
    items = _items(tree)
    scope = SCOPE_FIELDS.get(version.dialect, set())
    dropped = [i for i in items if isinstance(i, Cond) and i.field.lower() in scope]
    if dropped:
        items = [i for i in items if i not in dropped]
        notes.append(f"{', '.join(_describe(d) for d in dropped)} was left out: it only chooses where "
                     f"{version.label} searches.")
    scored = []
    for kind, f in kind_filters(version).items():
        hit = [i for i in items if _implied(i, f)]
        if hit:
            scored.append((len(hit), kind, hit, f))
    if not scored:
        if not items:
            raise ParseError("the query has no conditions")
        return None, _rebuild(items), "", notes, []
    best = max(s[0] for s in scored)
    top = [s for s in scored if s[0] == best]
    cands = [s[1] for s in top]
    pick = next((s for s in top if s[1] == chosen), None) or (top[0] if len(top) == 1 else None)
    if pick is None:
        return None, _rebuild(items), "", notes, cands
    _, kind, hit, f = pick
    rest = [i for i in items if i not in hit]
    if not rest:
        raise ParseError("the query has only its event filter: converted, it would match every "
                         f"{EVENT_LABELS.get(kind, kind)} event")
    if len(hit) < len(f):
        shown = [_describe(h) for h in hit if not (isinstance(h, Cond) and h.field == TRUE)]
        notes.append(f"Read {', '.join(shown)} as the {EVENT_LABELS.get(kind, kind)} event filter; the converted "
                     "queries use that kind's full event filter, which can be narrower.")
    return kind, _rebuild(rest), "filter", notes, cands


# ----------------------------------------------------------------------------- fields

def field_map(version, kind: str | None) -> dict:
    """Generic field -> the target's field for one event kind (overrides applied, removed fields dropped)."""
    out = dict(version.fields or {})
    if kind:
        out.update((version.field_overrides or {}).get(kind) or {})
    return {k: v for k, v in out.items() if v}


def reverse_fields(version, kind: str | None, vocabulary_order: list[str] | None = None) -> dict:
    """The target's field -> [generic fields], in vocabulary order."""
    order = {f: i for i, f in enumerate(vocabulary_order or [])}
    rev: dict[str, list[str]] = {}
    for generic, target in field_map(version, kind).items():
        rev.setdefault(target, []).append(generic)
    for k in rev:
        rev[k].sort(key=lambda g: order.get(g, 10_000))
    return rev


def _meaning(cands: list[str], kind: str | None) -> tuple[str, bool]:
    """(the generic field a source field holds, whether that was a choice between different meanings)."""
    fam = KIND_FAMILIES.get(kind or "", ())
    pool = [c for c in cands if c.startswith(fam)] or list(cands)
    pool.sort(key=lambda c: MEANING_ORDER.index(c) if c in MEANING_ORDER else len(MEANING_ORDER))
    pick = pool[0]
    distinct = [c for c in pool if c != pick and not any({pick, c} <= e for e in EQUIVALENT)]
    return pick, bool(distinct)


def _field_key(name: str) -> str:
    """Field names compared loosely: case, quotes around an AQL name and spaces inside a function call ignored."""
    name = name.strip()
    if len(name) > 1 and name[0] == name[-1] == '"':
        name = name[1:-1].replace('""', '"')
    return re.sub(r"\s*([()])\s*", r"\1", name).lower()


def _shown(name: str) -> str:
    """A field name as shown in a message (AQL quotes removed)."""
    name = name.strip()
    return name[1:-1] if len(name) > 1 and name[0] == name[-1] == '"' else name


def _cond_list(node):
    if isinstance(node, Cond):
        yield node
    elif isinstance(node, Not):
        yield from _cond_list(node.child)
    else:
        for c in node.children:
            yield from _cond_list(c)


def _to_generic(node, version, kind, vocabulary_order, notes):
    rev = reverse_fields(version, kind, vocabulary_order)
    loose = {}
    for k, v in rev.items():
        loose.setdefault(_field_key(k), v)
    other_kinds = {}
    for k in (version.field_overrides or {}):
        for t in field_map(version, k).values():
            other_kinds.setdefault(_field_key(t), k)
    hint = CS_HINTS.get(version.dialect, "")
    filter_fields = {_field_key(c.field) for items in kind_filters(version).values() for i in items
                     for c in _cond_list(i)}

    def walk(n):
        if isinstance(n, Cond):
            name = _shown(n.field)
            if n.field == SOURCE:
                raise ParseError(f"the query reads {n.value}, which isn't where any {version.label} event kind "
                                 "Artemis knows is kept")
            if n.field in (TRUE, PLACEHOLDER):
                raise ParseError("couldn't read the query: a condition is missing")
            if n.op in (CS, EXISTS, RAW_RE) and _field_key(n.field) in filter_fields:
                raise ParseError(f"{_describe(n)} is part of an event filter, but no {version.label} event kind "
                                 "Artemis knows has exactly this filter"
                                 + (f" ({EVENT_LABELS.get(kind, kind)} events use a different one)" if kind else "")
                                 + ": converting it would widen the query. Remove it and choose the event kind to "
                                 "use Artemis' event filter instead.")
            if n.op == CS:
                raise ParseError(f"{name}{'!=' if n.negate else '='}{n.value}: a case-sensitive comparison can't be "
                                 "converted without widening the query (Artemis queries are case-insensitive)"
                                 + (f"; {hint}" if hint else ""))
            if n.op == EXISTS:
                raise ParseError(f"a check that {name} exists or is empty can't be converted")
            if n.op == RAW_RE:
                raise ParseError(f"{name}: the regex {n.value} can't be converted without widening the query (only "
                                 "a literal value with ^ and $ anchors and the i flag can)")
            cands = rev.get(n.field) or loose.get(_field_key(n.field))
            if not cands:
                where = (f" for {EVENT_LABELS.get(kind, kind)} events"
                         if kind and _field_key(n.field) in other_kinds else "")
                raise ParseError(f"field {name} is not mapped{where} on {version.label}: Artemis doesn't know what "
                                 "it means on other platforms")
            pick, guessed = _meaning(cands, kind)
            if guessed:
                note = (f"{name} can mean {' or '.join(cands)}; it was read as {pick}"
                        + (f" for {EVENT_LABELS.get(kind, kind)} events." if kind else "."))
                if note not in notes:
                    notes.append(note)
            alts = [pick] + [c for c in cands if c != pick and any({pick, c} <= e for e in EQUIVALENT)]
            return replace(n, field="|".join(alts))
        if isinstance(n, Not):
            return Not(walk(n.child))
        return n.__class__(tuple(walk(c) for c in n.children))

    return walk(node)


# ----------------------------------------------------------------------------- reading a query

def parse_query(text: str, version, event: str | None = None, vocabulary_order: list[str] | None = None,
                os: str | None = None) -> Parsed:
    """Read `text` (a query for `version`) into a Parsed tree with generic fields. Raises ParseError.
    `event`: the event kind the analyst picked, used when the query's own event filter can't be found.
    `os`: the endpoint OS the analyst picked ("linux" / "macos"), used when the template doesn't say."""
    if not isinstance(text, str) or not text.strip():
        raise ParseError("paste a query first")
    if len(text) > MAX_TEXT:
        raise ParseError("the query is longer than 200,000 characters")
    if not version.supported or not version.dialect:
        raise ParseError(f"{version.label} has no query language in Artemis")
    if version.dialect not in DIALECT_PARSERS:
        raise ParseError(f"Artemis can't read {version.label} queries yet")
    notes: list[str] = []
    kind, detected, cands, tree = None, "", [], None
    first_error = None
    os_found = None
    for k, cond_text, off, o in split_template(text, version, os):
        try:
            tree, notes = parse_conditions(cond_text, version.dialect)
        except ParseError as e:
            first_error = first_error or ParseError(str(e), None if e.pos is None else e.pos + off)
            continue
        kind, detected, os_found = k, "template", o
        break
    if kind is None:
        try:
            tree, notes = _parse_text(text, version.dialect)
        except ParseError as e:
            # the template's error is more precise, unless the whole-query reading found a stage to refuse
            if first_error and "stage" not in str(e):
                raise first_error
            raise
        kind, tree, how, more, cands = _detect_kind(tree, version, event)
        notes = more + [n for n in notes if n not in more]
        if kind:
            detected = "eventtype" if version.group == "kaspersky" and not version.query_template else how
    if kind is None and event:
        if cands and event not in cands:
            raise ParseError(f"the query's event filter is for {' or '.join(EVENT_LABELS.get(c, c) for c in cands)} "
                             f"events, not {EVENT_LABELS.get(event, event)}")
        kind, detected = event, "chosen"
    elif kind is not None and event and event != kind:
        notes.append(f"The query's own event filter is for {EVENT_LABELS.get(kind, kind)} events; it was used "
                     f"instead of the {EVENT_LABELS.get(event, event)} you picked.")
    generic = _to_generic(normalize(tree), version, kind, vocabulary_order, notes)
    if os_found is None and os in OS_NAMES and kind not in CLOUD_KINDS:
        os_found = os
    return Parsed(generic, kind, detected, notes, sum(1 for _ in _cond_list(generic)), cands, os_found)


# ----------------------------------------------------------------------------- resolving and rendering

def _prefer(cands, kind):
    fam = KIND_FAMILIES.get(kind or "", ())
    return next((c for c in cands if c.startswith(fam)), cands[0])


def resolve_fields(node, dest, kind):
    """Pick, for every field, a generic field the destination can render (fields holding the same value are
    interchangeable). Raises ParseError when a field has no equivalent there."""
    dmap = field_map(dest, kind)

    def walk(n):
        if isinstance(n, Cond):
            cands = n.field.split("|")
            avail = [c for c in cands if c in dmap]
            if not avail:
                raise ParseError(f"no {dest.label} field for {cands[0]}"
                                 + (f" on {EVENT_LABELS.get(kind, kind)} events" if kind else ""))
            return replace(n, field=avail[0] if len({dmap[c] for c in avail}) == 1 else _prefer(avail, kind))
        if isinstance(n, Not):
            return Not(walk(n.child))
        return n.__class__(tuple(walk(c) for c in n.children))

    return walk(node)


def convert(parsed: Parsed, dest, title: str = "Converted query") -> dict:
    """One destination card (dict): query or unavailable_reason, with notes."""
    notes = list(parsed.notes)
    base = {"target_id": dest.id, "label": dest.label, "group": dest.group, "title": title, "description": "",
            "source": "convert", "query": None, "unavailable_reason": None, "notes": []}
    if not dest.supported or not dest.dialect:
        return {**base, "unavailable_reason": dest.unsupported_message or f"{dest.label} has no query language"}
    if parsed.event is None:
        return {**base, "unavailable_reason": "the event kind is unknown: choose it so the converted query keeps "
                                              "an event filter"}
    try:
        ast = resolve_fields(parsed.ast, dest, parsed.event)
    except ParseError as e:
        return {**base, "unavailable_reason": str(e), "notes": notes}
    det = SimpleNamespace(title=title, description="", false_positives="", event=parsed.event, ast=ast,
                          source="convert", sigma_id=None, raw_queries=None, os=parsed.os)
    card = compile_card(det, "convert", dest)
    return {**base, "query": card.query, "unavailable_reason": card.unavailable_reason,
            "notes": notes + [n for n in card.notes if n not in notes]}


def neutral_text(node) -> str:
    """The parsed tree in a readable, vendor-neutral form (shown to the analyst)."""
    def lit(v):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def walk(n, top=False):
        if isinstance(n, Cond):
            f = n.field.replace("|", " / ")
            return f"{f} {'not ' if n.negate else ''}{'equals' if n.op == 'eq' else n.op} {lit(n.value)}"
        if isinstance(n, Not):
            return "not (" + walk(n.child) + ")"
        word = " and " if isinstance(n, And) else " or "
        text = word.join(walk(c) for c in n.children)
        return text if top else f"({text})"

    return walk(normalize(node), True)


def detect_source(text: str, versions, vocabulary_order=None) -> list[dict]:
    """Targets whose parser reads `text` completely, best first (its own event filter found first)."""
    out = []
    for v in versions:
        if not v.supported or v.dialect not in DIALECT_PARSERS:
            continue
        try:
            p = parse_query(text, v, None, vocabulary_order)
        except ParseError:
            continue
        rank = {"template": 0, "filter": 1, "eventtype": 1}.get(p.detected, 2)
        out.append({"target_id": v.id, "label": v.label, "rank": rank, "event": p.event})
    out.sort(key=lambda d: (d["rank"], next((i for i, x in enumerate(versions) if x.id == d["target_id"]), 0)))
    return out
