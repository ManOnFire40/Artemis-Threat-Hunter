import pytest

from artemis.detection_ast import And, Cond, Not, Or
from artemis.dialects import (DIALECTS, RenderError, render_aql, render_elastic_kql,
                              render_eql, render_esql, render_spl)
from artemis.versions import load_vocabulary
from pathlib import Path

FM = {"process.command_line": "CommandLine", "process.image": "Image"}
EM = {"process.command_line": "process.command_line", "process.image": "process.executable"}
QM = {"process.command_line": '"Process CommandLine"', "process.image": '"Process Path"'}


def test_vocabulary_additions():
    fields, _ = load_vocabulary(Path(__file__).resolve().parent.parent / "content")
    for f in ("actor.image", "winlog.target_user", "winlog.subject_user", "winlog.logon_type",
              "winlog.service_name", "winlog.ticket_encryption", "winlog.status", "winlog.channel"):
        assert f in fields


def test_registered():
    for k in ("spl", "aql", "elastic_kql", "eql", "esql"):
        assert k in DIALECTS


def test_spl_ops_and_escaping():
    assert render_spl(Cond("process.image", "endswith", "\\schtasks.exe"), FM) == 'Image="*\\\\schtasks.exe"'
    assert render_spl(Cond("process.command_line", "contains", '/c "x"'), FM) == 'CommandLine="*/c \\"x\\"*"'
    assert render_spl(Cond("process.command_line", "eq", "a", True), FM) == 'NOT CommandLine="a"'


def test_spl_rejects_star():
    with pytest.raises(RenderError, match=r"value contains \* \(wildcard in SPL\)"):
        render_spl(Cond("process.command_line", "contains", "a*b"), FM)


def test_aql_ops_and_escaping():
    assert render_aql(Cond("process.command_line", "contains", "it's"), QM) == "\"Process CommandLine\" ILIKE '%it''s%'"
    assert render_aql(Cond("process.image", "endswith", "\\x.exe", True), QM) == "NOT \"Process Path\" ILIKE '%\\x.exe'"


def test_aql_rejects_percent():
    with pytest.raises(RenderError, match="value contains % \\(wildcard in AQL LIKE\\)"):
        render_aql(Cond("process.command_line", "contains", "50%"), QM)


def test_grouping_parenthesized_spl():
    q = And((Cond("process.image", "eq", "a"),
             Or((Cond("process.command_line", "eq", "b"), Cond("process.command_line", "eq", "c")))))
    assert render_spl(q, FM) == 'Image="a" AND (CommandLine="b" OR CommandLine="c")'


def test_unmapped_field():
    with pytest.raises(RenderError, match="field x not collected on this platform"):
        render_spl(Cond("x", "eq", "a"), FM)


def test_kql_escaping():
    assert render_elastic_kql(Cond("process.command_line", "contains", "a:b (x)"), EM) == "process.command_line : *a\\:b \\(x\\)*"
    assert render_elastic_kql(Cond("process.image", "endswith", "\\x.exe"), EM) == "process.executable : *\\\\x.exe"
    assert render_elastic_kql(Cond("process.image", "eq", 'C:\\a "b"', True), EM) == 'not process.executable : "C:\\\\a \\"b\\""'


def test_kql_unquoted_whitespace_is_literal_not_escaped():
    # KQL grammar (kibana grammar.peggy): `\\ ` is not an escape; interior spaces stay in an unquoted value.
    assert render_elastic_kql(Cond("process.command_line", "contains", "/create /tn"), EM) == "process.command_line : */create /tn*"


def test_kql_edge_whitespace_shielded_by_wildcard():
    assert render_elastic_kql(Cond("process.command_line", "contains", " -enc "), EM) == "process.command_line : * -enc *"
    assert render_elastic_kql(Cond("process.command_line", "startswith", "x "), EM) == "process.command_line : x *"
    assert render_elastic_kql(Cond("process.command_line", "endswith", " x"), EM) == "process.command_line : * x"
    assert render_elastic_kql(Cond("process.command_line", "eq", " x "), EM) == 'process.command_line : " x "'


@pytest.mark.parametrize("op,value", [("startswith", " lead"), ("endswith", "trail ")])
def test_kql_rejects_unshielded_edge_whitespace(op, value):
    with pytest.raises(RenderError, match="cannot be expressed as an unquoted KQL value"):
        render_elastic_kql(Cond("process.command_line", op, value), EM)


@pytest.mark.parametrize("op,value,want", [
    ("contains", "cannot be", "*can\\not be*"),
    ("startswith", "not exist", "\\not exist*"),
    ("contains", "a or b", "*a \\or b*"),
    ("contains", "x AND y", "*x \\AND y*"),
    ("startswith", "AND x", "\\AND x*"),
    ("contains", "NOT x", "*\\NOT x*"),
    ("contains", "note or", "*note or*"),
    ("endswith", "go or", "*go or"),
])
def test_kql_escapes_keywords(op, value, want):
    assert render_elastic_kql(Cond("process.command_line", op, value), EM) == f"process.command_line : {want}"


def test_kql_rejects_star():
    with pytest.raises(RenderError, match=r"value contains \* \(wildcard in KQL\)"):
        render_elastic_kql(Cond("process.command_line", "eq", "a*"), EM)


def test_eql():
    assert render_eql(Cond("process.image", "endswith", "\\x.exe"), EM) == 'process.executable : "*\\\\x.exe"'
    with pytest.raises(RenderError, match="wildcard character \\(EQL\\)"):
        render_eql(Cond("process.command_line", "contains", "a?b"), EM)


def test_esql_lowercases_and_escapes():
    assert render_esql(Cond("process.image", "endswith", "\\PowerShell.exe"), EM) == 'TO_LOWER(process.executable) LIKE """*\\\\powershell.exe"""'
    assert render_esql(Cond("process.command_line", "eq", "A", True), EM) == 'NOT TO_LOWER(process.command_line) == "a"'
    with pytest.raises(RenderError, match=r"wildcard character \(ES\|QL\)"):
        render_esql(Cond("process.command_line", "contains", 'a"""b'), EM)


def test_esql_like_rejects_quote_but_eq_allows():
    for op, v in (("endswith", 'a"'), ("contains", 'x"y')):
        with pytest.raises(RenderError, match=r"quote character \(ES\|QL LIKE\)"):
            render_esql(Cond("process.image", op, v), EM)
    assert render_esql(Cond("process.image", "eq", 'a"'), EM) == 'TO_LOWER(process.executable) == "a\\""'


def test_kql_eql_lowercase_joiners():
    q = And((Cond("process.image", "eq", "a"), Or((Cond("process.command_line", "eq", "b"), Cond("process.command_line", "eq", "c")))))
    assert render_eql(q, EM) == 'process.executable : "a" and (process.command_line : "b" or process.command_line : "c")'
    assert render_elastic_kql(q, EM) == 'process.executable : "a" and (process.command_line : "b" or process.command_line : "c")'


def test_not_normalized_first():
    q = Not(Or((Cond("process.image", "eq", "a"), Cond("process.command_line", "eq", "b"))))
    assert render_spl(q, FM) == 'NOT Image="a" AND NOT CommandLine="b"'
