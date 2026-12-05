from pathlib import Path

import pytest

from artemis.detection_ast import And, Cond, Not, Or
from artemis.library import load_techniques, parse_detection_block
from artemis.versions import load_vocabulary

ROOT = Path(__file__).resolve().parent.parent


def test_selection_and_list_or():
    ast = parse_detection_block({"sel": {"process.image|endswith": "\\schtasks.exe",
        "process.command_line|contains": ["/create", "/change"]}, "condition": "sel"})
    assert ast == And((Cond("process.image", "endswith", "\\schtasks.exe"),
        Or((Cond("process.command_line", "contains", "/create"), Cond("process.command_line", "contains", "/change")))))


def test_condition_expression():
    ast = parse_detection_block({"a": {"process.name": "x"}, "f1": {"user.name": "s"}, "f2": {"user.name": "t"},
        "condition": "a and not 1 of f*"})
    assert ast == And((Cond("process.name", "eq", "x"), Not(Or((Cond("user.name", "eq", "s"), Cond("user.name", "eq", "t"))))))


def test_unsupported_modifier():
    with pytest.raises(ValueError, match="unsupported modifier re"):
        parse_detection_block({"a": {"process.name|re": "x"}, "condition": "a"})


def test_all_modifier_and_all_of_them_and_precedence():
    ast = parse_detection_block({"a": {"process.name|contains|all": ["x", "y"]}, "b": {"user.name": "u"},
        "c": {"user.name": "v"}, "condition": "a or b and c"})
    assert ast == Or((And((Cond("process.name", "contains", "x"), Cond("process.name", "contains", "y"))),
                      And((Cond("user.name", "eq", "u"), Cond("user.name", "eq", "v")))))
    ast = parse_detection_block({"s1": {"user.name": "u"}, "s2": {"user.name": "v"}, "condition": "all of them"})
    assert ast == And((Cond("user.name", "eq", "u"), Cond("user.name", "eq", "v")))
    ast = parse_detection_block({"s1": [{"user.name": "u"}, {"user.name": "v"}], "condition": "(s1)"})
    assert ast == Or((Cond("user.name", "eq", "u"), Cond("user.name", "eq", "v")))


def test_bad_file_is_reported_not_raised(tmp_path):
    (tmp_path / "T1.yaml").write_text("id: T2\nname: x\ntactic: y\ndetections: []\n")
    (tmp_path / "T3.yaml").write_text(": : not yaml")
    techs, errors = load_techniques([tmp_path], {"process.name"})
    assert techs == [] and len(errors) == 2


BODY = "id: T1\nname: {n}\ntactic: X\ndetections:\n  - title: t\n    false_positives: none\n    event: {e}\n    detection: {{sel: {{{f}: a}}, condition: sel}}\n"


def test_override_dir_wins(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"; a.mkdir(); b.mkdir()
    (a / "T1.yaml").write_text(BODY.format(n="base", e="process_start", f="process.name"))
    (b / "T1.yaml").write_text(BODY.format(n="override", e="process_start", f="process.name"))
    techs, errors = load_techniques([a, b], {"process.name"})
    assert errors == [] and [t.name for t in techs] == ["override"]


def test_vocabulary_validation(tmp_path):
    (tmp_path / "T1.yaml").write_text(BODY.format(n="x", e="process_start", f="bogus.field"))
    techs, errors = load_techniques([tmp_path], {"process.name"})
    assert techs == [] and "bogus.field" in errors[0]
    (tmp_path / "T1.yaml").write_text(BODY.format(n="x", e="nope", f="process.name"))
    techs, errors = load_techniques([tmp_path], {"process.name"}, event_kinds={"process_start"})
    assert techs == [] and "nope" in errors[0]


def test_fixture_loads_with_real_vocabulary():
    fields, kinds = load_vocabulary(ROOT / "content")
    techs, errors = load_techniques([ROOT / "tests" / "fixtures" / "techniques"], fields, event_kinds=kinds)
    assert errors == []
    assert techs[0].id == "T9999.001" and techs[0].detections[0].source == "curated"


@pytest.mark.parametrize("value,msg", [
    (None, "null/boolean value unsupported"), (True, "null/boolean value unsupported"),
    ([("a"), None], "null/boolean value unsupported"),
    (1, "unquoted number value; quote it in YAML"), (0.5, "unquoted number value; quote it in YAML"),
    ([1, "a"], "unquoted number value; quote it in YAML"),
])
def test_non_string_values_rejected(value, msg):
    with pytest.raises(ValueError, match=msg):
        parse_detection_block({"s": {"file.name": value}, "condition": "s"})


def test_quoted_numbers_ok():
    assert parse_detection_block({"s": {"net.remote_port": "3389"}, "condition": "s"}) == Cond("net.remote_port", "eq", "3389")


def _tech_file(tmp_path, extra):
    (tmp_path / "T1.yaml").write_text(
        "id: T1\nname: n\ntactic: t\ndetections:\n  - title: x\n    false_positives: y\n    event: process_start\n"
        + extra + "    detection:\n      s: {process.name: a}\n      condition: s\n")
    return tmp_path


@pytest.mark.parametrize("source,ok", [("curated", True), ("auto", True), ("manual", False), ("", False)])
def test_source_validated(tmp_path, source, ok):
    vocab, kinds = load_vocabulary(ROOT / "content")
    techs, errors = load_techniques([_tech_file(tmp_path, f"    source: '{source}'\n")], vocab, kinds)
    assert bool(techs) is ok
    if not ok:
        assert "source" in errors[0]


def test_source_defaults_to_curated(tmp_path):
    vocab, kinds = load_vocabulary(ROOT / "content")
    techs, errors = load_techniques([_tech_file(tmp_path, "")], vocab, kinds)
    assert not errors and techs[0].detections[0].source == "curated"


@pytest.mark.parametrize("value", ["", ["ok", ""]])
def test_empty_value_rejected(value):
    with pytest.raises(ValueError, match="empty value"):
        parse_detection_block({"a": {"process.name|contains": value}, "condition": "a"})
