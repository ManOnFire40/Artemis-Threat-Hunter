import pytest
from artemis.detection_ast import Cond, And, Or, Not
from artemis.dialects import render_kata7, render_kata_legacy, RenderError

FM = {"process.command_line": "StartupParameters", "parent.image": "ParentFileFullName",
      "file.full_name": "FileFullName"}

def test_ops():
    assert render_kata7(Cond("process.command_line","contains","-enc"), FM) == "StartupParameters == '*-enc*'"
    assert render_kata7(Cond("parent.image","endswith","\\winword.exe"), FM) == "ParentFileFullName == '*\\winword.exe'"
    assert render_kata7(Cond("file.full_name","startswith","C:\\Users\\"), FM) == "FileFullName == 'C:\\Users\\*'"

def test_negation_and_grouping():
    q = And((Cond("parent.image","endswith","\\x.exe"), Not(Or((Cond("process.command_line","eq","a"), Cond("process.command_line","eq","b"))))))
    assert render_kata7(q, FM) == "ParentFileFullName == '*\\x.exe' AND StartupParameters != 'a' AND StartupParameters != 'b'"

def test_or_inside_and_is_parenthesized():
    q = And((Cond("parent.image","eq","p"), Or((Cond("process.command_line","eq","a"), Cond("process.command_line","eq","b")))))
    assert render_kata7(q, FM) == "ParentFileFullName == 'p' AND (StartupParameters == 'a' OR StartupParameters == 'b')"

def test_unmapped_field():
    with pytest.raises(RenderError, match="field registry.key not collected"):
        render_kata7(Cond("registry.key","eq","x"), FM)

def test_quote_in_value():
    with pytest.raises(RenderError, match="quote character"):
        render_kata7(Cond("process.command_line","contains","it's"), FM)

def test_condition_limit():
    q = Or(tuple(Cond("process.command_line","eq",str(i)) for i in range(26)))
    with pytest.raises(RenderError, match="exceeds 25 conditions"):
        render_kata7(q, FM)
    render_kata7(Or(tuple(Cond("process.command_line","eq",str(i)) for i in range(25))), FM)

def test_legacy_ops():
    assert render_kata_legacy(Cond("process.command_line","contains","-enc"), FM) == 'StartupParameters CONTAINS "-enc"'
    assert render_kata_legacy(Cond("parent.image","endswith","\\winword.exe", True), FM) == 'ParentFileFullName !ENDS "\\winword.exe"'
    assert render_kata_legacy(Cond("file.full_name","startswith","C:\\"), FM) == 'FileFullName STARTS "C:\\"'

def test_legacy_quote():
    with pytest.raises(RenderError, match="quote character"):
        render_kata_legacy(Cond("process.command_line","eq",'say "hi"'), FM)

def test_legacy_no_limit():
    render_kata_legacy(Or(tuple(Cond("process.command_line","eq",str(i)) for i in range(40))), FM)


@pytest.mark.parametrize("render", [render_kata7, render_kata_legacy])
@pytest.mark.parametrize("op", ["eq", "contains", "startswith", "endswith"])
@pytest.mark.parametrize("ch", ["*", "?"])
def test_kata_refuses_literal_wildcard_chars(render, op, ch):
    from artemis.dialects import LiteralCharError
    with pytest.raises(LiteralCharError) as e:
        render(Cond("process.command_line", op, f"a{ch}b"), FM)
    assert e.value.char == ch


# --- kedr8: KEDR Expert 8.0 SQL (ClickHouse string/LIKE escaping, spec 9.2) ---
from artemis.dialects import DIALECTS, EVENT_FILTERS, kedr8_event_filter, render_kedr8

K8 = {"process.command_line": "ProcessCmdline", "process.image": "ProcessFileFullname",
      "file.full_name": "FileFullname", "host.name": "HostName"}


def test_kedr8_registered():
    assert DIALECTS["kedr8"] is render_kedr8 and EVENT_FILTERS["kedr8"] is kedr8_event_filter


def test_kedr8_ops_use_ilike_with_percent():
    c = "process.command_line"
    assert render_kedr8(Cond(c, "eq", "whoami"), K8) == "ProcessCmdline ILIKE 'whoami'"
    assert render_kedr8(Cond(c, "contains", "-enc"), K8) == "ProcessCmdline ILIKE '%-enc%'"
    assert render_kedr8(Cond(c, "startswith", "cmd"), K8) == "ProcessCmdline ILIKE 'cmd%'"
    assert render_kedr8(Cond(c, "endswith", ".ps1"), K8) == "ProcessCmdline ILIKE '%.ps1'"


def test_kedr8_negation_and_nesting():
    q = And((Cond("process.image", "endswith", "x.exe"),
             Not(Or((Cond("process.command_line", "eq", "a"), Cond("process.command_line", "contains", "b")))),
             Or((Cond("host.name", "eq", "h1"), And((Cond("host.name", "eq", "h2"),
                                                     Cond("file.full_name", "startswith", "C")))))))
    assert render_kedr8(q, K8) == (
        "ProcessFileFullname ILIKE '%x.exe' AND NOT ProcessCmdline ILIKE 'a' AND NOT ProcessCmdline ILIKE '%b%'"
        " AND (HostName ILIKE 'h1' OR (HostName ILIKE 'h2' AND FileFullname ILIKE 'C%'))")


@pytest.mark.parametrize("value,sql", [
    ("C:\\Windows", "'%C:\\\\\\\\Windows%'"),          # one \ in data -> \\\\ in the SQL text
    ("50%", "'%50\\\\%%'"),                              # literal % -> \\% (never a wildcard)
    ("a_b", "'%a\\\\_b%'"),                              # literal _ -> \\_
    ("O'Brien", "'%O\\'Brien%'"),                        # quote -> \'
    ("\\'%_", "'%\\\\\\\\\\'\\\\%\\\\_%'"),              # all four together
])
def test_kedr8_escaping_in_patterns(value, sql):
    assert render_kedr8(Cond("process.command_line", "contains", value), K8) == f"ProcessCmdline ILIKE {sql}"


def test_kedr8_never_widens_star_question_or_edge_space():
    # * and ? are not LIKE wildcards: kept as-is; edge whitespace and Unicode kept byte for byte
    assert render_kedr8(Cond("process.command_line", "eq", " a*b? "), K8) == "ProcessCmdline ILIKE ' a*b? '"
    assert render_kedr8(Cond("process.command_line", "contains", "Ünïcødé ✓"), K8) == \
        "ProcessCmdline ILIKE '%Ünïcødé ✓%'"


def test_kedr8_unmapped_field_refused():
    with pytest.raises(RenderError, match="not collected"):
        render_kedr8(Cond("registry.key", "eq", "x"), K8)


def test_kedr8_event_filter_single_and_list():
    assert kedr8_event_filter("Process") == "EventType = 'Process'"
    assert kedr8_event_filter(["Process"]) == "EventType = 'Process'"
    assert kedr8_event_filter(["File Create", "File Modify"]) == "EventType IN ('File Create', 'File Modify')"
    # plain string literals: \ and ' escaped, % and _ left alone (not a pattern)
    assert kedr8_event_filter(["a_b%", "O'x\\y"]) == "EventType IN ('a_b%', 'O\\'x\\\\y')"
    assert kedr8_event_filter(None) is None and kedr8_event_filter([]) is None
