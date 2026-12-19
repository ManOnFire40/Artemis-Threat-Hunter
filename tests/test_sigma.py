from pathlib import Path

import pytest
import yaml

from artemis.library import parse_detection_block  # noqa: F401
from artemis.sigma import ImportReport, import_sigma_folder
from artemis.versions import load_vocabulary

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "sigma"
TAX = ROOT / "content" / "sigma_taxonomy.yaml"
VOCAB, _ = load_vocabulary(ROOT / "content")


def run(folder):
    return import_sigma_folder(folder, TAX, VOCAB)


def reason(report, name):
    return next(r for f, r in report.skipped if Path(f).name == name)


def test_fixtures_import():
    rep = run(FIX)
    assert isinstance(rep, ImportReport)
    assert rep.converted == 2
    ids = {t.id for t in rep.techniques}
    assert {"T1053.005", "T1547.001"} <= ids
    assert "T1059.001" not in ids
    for t in rep.techniques:
        assert t.tactic == "Imported" and t.name == t.id
        for d in t.detections:
            assert d.source == "auto" and d.sigma_id
    t = next(t for t in rep.techniques if t.id == "T1053.005")
    d = t.detections[0]
    assert d.event == "process_start"
    assert d.false_positives == "Software installers, Administrators"
    assert d.title == "Schtasks Persistence Creation"


def test_skip_reasons():
    rep = run(FIX)
    assert "unsupported modifier re" in reason(rep, "bad_regex.yml")
    assert "aggregation" in reason(rep, "bad_aggregation.yml")
    assert "keyword list" in reason(rep, "bad_keywords.yml")
    assert "YAML" in reason(rep, "bad_yaml.yml")
    assert len(rep.skipped) == 4


def test_multi_tag_and_defaults(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "r.yml").write_text(yaml.safe_dump({
        "title": "T", "id": "x", "tags": ["attack.t1003", "attack.t1003.001"],
        "logsource": {"category": "network_connection"},
        "detection": {"s": {"DestinationPort": 3389}, "condition": "s"}}))
    rep = run(tmp_path)
    assert rep.converted == 1
    assert {t.id for t in rep.techniques} == {"T1003", "T1003.001"}
    d = rep.techniques[0].detections[0]
    assert d.false_positives == "Not documented" and d.description == ""
    assert d.event == "network"
    assert d.ast.value == "3389" and d.ast.field == "net.remote_port"


def rule(tmp_path, category, det, tags=("attack.t1055",)):
    (tmp_path / "r.yml").write_text(yaml.safe_dump({
        "title": "T", "id": "x", "tags": list(tags),
        "logsource": {"category": category}, "detection": det}))
    return run(tmp_path)


@pytest.mark.parametrize("category,det,expect", [
    ("process_creation", {"s": {"CommandLine": None}, "condition": "s"}, "null/boolean value unsupported"),
    ("process_creation", {"s": {"CommandLine": ["a", None]}, "condition": "s"}, "null/boolean value unsupported"),
    ("process_creation", {"s": {"Image": True}, "condition": "s"}, "null/boolean value unsupported"),
    ("process_access", {"s": {"TargetImage|endswith": "\\lsass.exe"}, "condition": "s"}, "unmapped field"),
    ("file_event", {"s": {"CommandLine|endswith": "\\x.exe"}, "condition": "s"}, "field CommandLine not representable for category file_event"),
    ("registry_set", {"s": {"ParentImage|endswith": "\\x.exe"}, "condition": "s"}, "field ParentImage not representable for category registry_set"),
    ("network_connection", {"s": {"User": "x"}, "condition": "s"}, "field User not representable for category network_connection"),
    ("process_access", {"s": {"Image|endswith": "\\x.exe"}, "condition": "s"}, "field Image not representable for category process_access"),
    ("process_creation", {"s": {"Bogus": "a"}, "condition": "s"}, "unmapped field"),
    ("weird_category", {"s": {"Image": "a"}, "condition": "s"}, "category"),
    ("process_creation", {"s": "just a string", "condition": "s"}, "keyword list"),
    ("process_creation", {"s": {"Image": "a"}, "condition": "s and nope"}, "nope"),
])
def test_skips(tmp_path, category, det, expect):
    rep = rule(tmp_path, category, det)
    assert rep.converted == 0
    assert expect in rep.skipped[0][1]


def test_process_access_maps_source_image(tmp_path):
    rep = rule(tmp_path, "process_access", {"s": {"SourceImage|endswith": "\\a.exe", "GrantedAccess": "0x1010"}, "condition": "s"})
    assert rep.converted == 1
    d = rep.techniques[0].detections[0]
    assert d.event == "process_access"
    assert {c.field for c in d.ast.children} == {"process.image", "access.rights"}


def test_no_technique_tag(tmp_path):
    rep = rule(tmp_path, "process_creation", {"s": {"Image": "a"}, "condition": "s"}, tags=("attack.execution",))
    assert "no ATT&CK technique tag" in rep.skipped[0][1]


def test_non_dict_rule_and_missing_fields_never_raise(tmp_path):
    (tmp_path / "a.yml").write_text("- just\n- a list\n")
    (tmp_path / "b.yml").write_text("title: x\ntags: [attack.t1059]\n")
    rep = run(tmp_path)
    assert rep.converted == 0 and len(rep.skipped) == 2


def ast_of(rep):
    return rep.techniques[0].detections[0].ast


def one(tmp_path, field, value, category="process_creation"):
    return rule(tmp_path, category, {"s": {field: value}, "condition": "s"})


@pytest.mark.parametrize("value,op,expected", [
    ("*-enc*", "contains", "-enc"),
    ("-enc*", "startswith", "-enc"),
    ("*\\cmd.exe", "endswith", "\\cmd.exe"),
    ("*\\\\*", "contains", "\\"),
    ("plain", "eq", "plain"),
])
def test_unmodified_wildcards_become_operators(tmp_path, value, op, expected):
    rep = one(tmp_path, "CommandLine", value)
    assert rep.converted == 1, rep.skipped
    node = ast_of(rep)
    assert (node.field, node.op, node.value) == ("process.command_line", op, expected)


@pytest.mark.parametrize("value", ["a*b", "*a*b*", "a?b", "?a", "*a?", "a\\*b*c", "*", "**"])
def test_other_wildcards_skipped(tmp_path, value):
    rep = one(tmp_path, "CommandLine", value)
    assert rep.converted == 0
    assert "wildcard value unsupported" in rep.skipped[0][1]


@pytest.mark.parametrize("value,op,expected", [
    ("a\\*b", "eq", "a*b"), ("*a\\*", "endswith", "a*"), ("\\?x", "eq", "?x"), ("*a\\?b*", "contains", "a?b"),
])
def test_escaped_wildcards_are_literal(tmp_path, value, op, expected):
    rep = one(tmp_path, "CommandLine", value)
    assert rep.converted == 1, rep.skipped
    node = ast_of(rep)
    assert (node.op, node.value) == (op, expected)


@pytest.mark.parametrize("key,value,expected", [
    ("CommandLine|contains", "a\\*b", "a*b"), ("CommandLine|endswith", "\\?x", "?x"),
    ("CommandLine|startswith", "C:\\x\\a\\*", "C:\\x\\a*"),
])
def test_escaped_wildcards_with_modifiers_are_literal(tmp_path, key, value, expected):
    rep = one(tmp_path, key, value)
    assert rep.converted == 1, rep.skipped
    assert ast_of(rep).value == expected


@pytest.mark.parametrize("key,value", [
    ("CommandLine|contains", "a*b"), ("CommandLine|startswith", "*a"),
    ("CommandLine|endswith", "a?"), ("CommandLine|contains", ["ok", "x*"]),
])
def test_modified_values_with_wildcards_skipped(tmp_path, key, value):
    rep = one(tmp_path, key, value)
    assert rep.converted == 0
    assert "wildcard value unsupported" in rep.skipped[0][1]


def test_mixed_wildcard_list_expands_to_or(tmp_path):
    rep = one(tmp_path, "Image", ["*\\a.exe", "C:\\x\\\\*", "*\\b.exe"])
    assert rep.converted == 1, rep.skipped
    from artemis.detection_ast import Cond, Or
    assert ast_of(rep) == Or((
        Or((Cond("process.image", "endswith", "\\a.exe"), Cond("process.image", "endswith", "\\b.exe"))),
        Cond("process.image", "startswith", "C:\\x\\")))


def test_mixed_wildcard_list_with_all(tmp_path):
    rep = one(tmp_path, "CommandLine|all", ["*-a*", "-b*"])
    from artemis.detection_ast import And, Cond
    assert ast_of(rep) == And((Cond("process.command_line", "contains", "-a"),
                               Cond("process.command_line", "startswith", "-b")))


def test_original_file_name_unmapped(tmp_path):
    rep = one(tmp_path, "OriginalFileName", "cmd.exe")
    assert rep.converted == 0
    assert "unmapped field OriginalFileName" in rep.skipped[0][1]


@pytest.mark.parametrize("field,category", [("PipeName", "pipe_created")])
@pytest.mark.parametrize("value", ["x", "*x", "x*"])
def test_contains_only_fields_reject_other_ops(tmp_path, field, category, value):
    rep = one(tmp_path, field, value, category)
    assert rep.converted == 0
    assert f"{field} only supported with contains" in rep.skipped[0][1]


@pytest.mark.parametrize("field,category", [("PipeName", "pipe_created")])
def test_contains_only_fields_allow_contains(tmp_path, field, category):
    for key, value in ((field, "*x*"), (field + "|contains", "x")):
        assert one(tmp_path, key, value, category).converted == 1
    assert one(tmp_path, field + "|endswith", "x", category).converted == 0


@pytest.mark.parametrize("key,value", [("TargetObject", "x"), ("TargetObject|endswith", "\\Run\\x"),
                                       ("TargetObject|startswith", "HKLM\\x"), ("TargetObject|contains", "x")])
def test_target_object_maps_to_registry_path(tmp_path, key, value):
    from artemis.detection_ast import Cond
    rep = one(tmp_path, key, value, "registry_set")
    assert rep.converted == 1
    assert ast_of(rep).field == "registry.path"


@pytest.mark.parametrize("value", ["DWORD (0x00000001)", "QWORD (0x1)", ["ok", "DWORD (0x0)"]])
def test_sysmon_registry_value_format_skipped(tmp_path, value):
    rep = one(tmp_path, "Details", value, "registry_set")
    assert rep.converted == 0
    assert "Sysmon registry value format" in rep.skipped[0][1]


def test_registry_details_plain_value_ok(tmp_path):
    assert one(tmp_path, "Details", "Enabled", "registry_set").converted == 1


@pytest.mark.parametrize("product,ok", [("windows", True), ("Windows", True), (None, True), ("linux", True), ("macos", True),
                                         ("aws", False), ("okta", False)])
def test_logsource_product(tmp_path, product, ok):
    ls = {"category": "process_creation"}
    if product:
        ls["product"] = product
    (tmp_path / "r.yml").write_text(yaml.safe_dump({
        "title": "T", "id": "x", "tags": ["attack.t1055"], "logsource": ls,
        "detection": {"s": {"Image": "a"}, "condition": "s"}}))
    rep = run(tmp_path)
    assert (rep.converted == 1) is ok
    if not ok:
        assert rep.skipped[0][1] == f"non-Windows rule (product: {product})"


def test_linux_rule_outside_process_file_network_is_skipped(tmp_path):
    (tmp_path / "r.yml").write_text(yaml.safe_dump({
        "title": "T", "id": "x", "tags": ["attack.t1055"], "logsource": {"product": "linux", "category": "dns_query"},
        "detection": {"s": {"QueryName": "a"}, "condition": "s"}}))
    rep = run(tmp_path)
    assert rep.converted == 0 and rep.skipped[0][1] == "non-Windows rule (product: linux)"


def test_image_on_file_event_maps_actor(tmp_path):
    rep = rule(tmp_path, "file_event", {"s": {"Image|endswith": "\\x.exe", "TargetFilename|endswith": ".lnk"}, "condition": "s"})
    assert rep.converted == 1, rep.skipped
    assert {c.field for c in ast_of(rep).children} == {"actor.image", "file.full_name"}


@pytest.mark.parametrize("category", ["registry_set", "registry_event", "registry_add", "network_connection", "dns_query", "pipe_created"])
def test_image_maps_actor_on_other_categories(tmp_path, category):
    assert one(tmp_path, "Image|endswith", "\\x.exe", category).converted == 1


def meta_rule(tmp_path, **extra):
    base = {"title": "T", "id": "x", "tags": ["attack.t1055"], "logsource": {"category": "process_creation"},
            "detection": {"s": {"Image": "a"}, "condition": "s"}}
    base.update(extra)
    (tmp_path / "r.yml").write_text(yaml.safe_dump(base))
    return run(tmp_path)


@pytest.mark.parametrize("status", ["deprecated", "unsupported"])
def test_status_deprecated_skipped(tmp_path, status):
    rep = meta_rule(tmp_path, status=status)
    assert rep.converted == 0
    assert rep.skipped[0][1] == f"status {status} excluded"


def test_status_drop_list_is_configurable(tmp_path):
    (tmp_path / "r.yml").write_text(yaml.safe_dump({
        "title": "T", "id": "x", "tags": ["attack.t1055"], "status": "experimental",
        "logsource": {"category": "process_creation"}, "detection": {"s": {"Image": "a"}, "condition": "s"}}))
    rep = import_sigma_folder(tmp_path, TAX, VOCAB, drop_statuses=("experimental",))
    assert rep.skipped[0][1] == "status experimental excluded"


def test_meta_author_level_status(tmp_path):
    d = meta_rule(tmp_path, author="Jane", level="high", status="test").techniques[0].detections[0]
    assert (d.author, d.level, d.status) == ("Jane", "high", "test")
    d = meta_rule(tmp_path, author=["A", "B"]).techniques[0].detections[0]
    assert (d.author, d.level, d.status) == ("A, B", None, None)


def run_cat(tmp_path, tags, catalog):
    (tmp_path / "r.yml").write_text(yaml.safe_dump({
        "title": "T", "id": "x", "tags": list(tags), "logsource": {"category": "process_creation"},
        "detection": {"s": {"Image": "a"}, "condition": "s"}}))
    return import_sigma_folder(tmp_path, TAX, VOCAB, catalog_ids=catalog)


def test_unknown_subtechnique_falls_back_to_parent(tmp_path):
    rep = run_cat(tmp_path, ["attack.t1003.999"], {"T1003"})
    assert rep.converted == 1
    assert [t.id for t in rep.techniques] == ["T1003"]


def test_unknown_technique_skipped_with_reason(tmp_path):
    rep = run_cat(tmp_path, ["attack.t9999"], {"T1003"})
    assert rep.converted == 0
    assert rep.skipped[0][1] == "technique T9999 not in ATT&CK catalog"
    rep = run_cat(tmp_path, ["attack.t9999.001"], {"T1003"})
    assert rep.skipped[0][1] == "technique T9999.001 not in ATT&CK catalog"


def test_catalog_known_ids_kept_and_none_keeps_all(tmp_path):
    assert [t.id for t in run_cat(tmp_path, ["attack.t1003.001"], {"T1003.001", "T1003"}).techniques] == ["T1003.001"]
    assert [t.id for t in run_cat(tmp_path, ["attack.t9999"], None).techniques] == ["T9999"]


def test_catalog_partial_tags_dedupe(tmp_path):
    rep = run_cat(tmp_path, ["attack.t1003", "attack.t1003.999", "attack.t9999"], {"T1003"})
    assert rep.converted == 1
    assert [t.id for t in rep.techniques] == ["T1003"]
    assert len(rep.techniques[0].detections) == 1


@pytest.mark.parametrize("value", ["", ["x", ""]])
def test_empty_value_skipped(tmp_path, value):
    rep = one(tmp_path, "CommandLine|contains", value)
    assert rep.converted == 0
    assert rep.skipped[0][1] == "empty value"


# pySigma SigmaString: `\*` `\?` are literal wildcard chars, `\\` is ONE backslash, a backslash before any
# other character (or at the end) is kept as typed.
@pytest.mark.parametrize("key,value,op,expected", [
    ("CommandLine|contains", "\\\\\\\\srv\\share", "contains", "\\\\srv\\share"),   # \\\\srv\share -> \\srv\share
    ("CommandLine", "\\\\\\\\server", "eq", "\\\\server"),
    ("CommandLine", "C:\\Windows\\", "eq", "C:\\Windows\\"),                         # lone backslashes kept
    ("CommandLine", "a\\\\*", "startswith", "a\\"),                                   # \\* -> backslash + wildcard
    ("CommandLine", "a\\\\\\*b", "eq", "a\\*b"),                                     # \\\* -> backslash + literal *
    ("CommandLine|endswith", "\\\\\\\\", "endswith", "\\\\"),
    ("CommandLine|contains", "x\\y\\\\z", "contains", "x\\y\\z"),
])
def test_backslash_escapes_follow_pysigma(tmp_path, key, value, op, expected):
    rep = one(tmp_path, key, value)
    assert rep.converted == 1, rep.skipped
    node = ast_of(rep)
    assert (node.op, node.value) == (op, expected)
