"""CrowdStrike Falcon (CQL), Cortex XDR (XQL) and SentinelOne (S1QL): renderers, targets and Sigma conversion."""
from pathlib import Path

import pytest

from artemis.compiler import compile_card
from artemis.detection_ast import And, Cond, Or
from artemis.dialects import DIALECTS, RenderError, render_cql, render_s1ql, render_xql
from artemis.sigma import import_sigma_folder
from artemis.versions import load_versions, load_vocabulary

ROOT = Path(__file__).resolve().parent.parent
C = ROOT / "content"
FIELDS, KINDS = load_vocabulary(C)
V = {v.id: v for v in load_versions(C)}
EDR_IDS = ["crowdstrike_cql", "cortex_xql", "sentinelone_s1ql"]

CM = {"process.image": "ImageFileName", "process.command_line": "CommandLine",
      "parent.image": "ParentBaseFileName", "net.remote_port": "RemotePort"}
XM = {"process.image": "action_process_image_path", "process.command_line": "action_process_image_command_line",
      "net.remote_port": "action_remote_port"}


def test_registered():
    assert DIALECTS["cql"] is render_cql and DIALECTS["xql"] is render_xql


# ---- CQL ----

@pytest.mark.parametrize("op,expected", [
    ("eq", "CommandLine=/^a\\.b$/i"), ("contains", "CommandLine=/a\\.b/i"),
    ("startswith", "CommandLine=/^a\\.b/i"), ("endswith", "CommandLine=/a\\.b$/i")])
def test_cql_ops(op, expected):
    assert render_cql(Cond("process.command_line", op, "a.b"), CM) == expected


def test_cql_escapes_regex_meta_and_slash():
    assert render_cql(Cond("process.command_line", "contains", 'a/b\\c*(d)[e]|f?+{g}^$"'), CM) == \
        'CommandLine=/a\\/b\\\\c\\*\\(d\\)\\[e\\]\\|f\\?\\+\\{g\\}\\^\\$\\"/i'


def test_cql_negation_and_grouping():
    q = And((Cond("process.image", "endswith", "\\x.exe"),
             Or((Cond("process.command_line", "contains", "a"), Cond("process.command_line", "contains", "b", True)))))
    assert render_cql(q, CM) == \
        "ImageFileName=/\\\\x\\.exe$/i and (CommandLine=/a/i or not CommandLine=/b/i)"


def test_cql_drive_letter_matches_device_path():
    assert render_cql(Cond("process.image", "startswith", "C:\\Windows\\"), CM) == \
        "ImageFileName=/^(?:[a-z]:|\\\\Device\\\\HarddiskVolume\\d+)\\\\Windows\\\\/i"
    # Only on device-path fields: a command line keeps its drive letter.
    assert render_cql(Cond("process.command_line", "contains", "C:\\x"), CM) == "CommandLine=/C:\\\\x/i"


def test_cql_basename_field():
    assert render_cql(Cond("parent.image", "endswith", "\\winword.exe"), CM) == "ParentBaseFileName=/^winword\\.exe$/i"
    assert render_cql(Cond("parent.image", "endswith", "\\winword.exe", True), CM) == \
        "not ParentBaseFileName=/^winword\\.exe$/i"
    assert render_cql(Cond("parent.image", "eq", "winword.exe"), CM) == "ParentBaseFileName=/^winword\\.exe$/i"
    for op, value in (("contains", "\\Temp\\"), ("eq", "C:\\x.exe"), ("startswith", "C:\\"), ("endswith", "\\a\\b.exe")):
        with pytest.raises(RenderError, match="cannot be expressed on ParentBaseFileName"):
            render_cql(Cond("parent.image", op, value), CM)


def test_cql_refuses_line_break():
    with pytest.raises(RenderError, match="cannot be expressed"):
        render_cql(Cond("process.command_line", "contains", "a\nb"), CM)


# ---- XQL ----

def test_xql_ops():
    assert render_xql(Cond("process.command_line", "eq", "a"), XM) == 'action_process_image_command_line = "a"'
    assert render_xql(Cond("process.command_line", "contains", "a"), XM) == 'action_process_image_command_line contains "a"'
    assert render_xql(Cond("process.image", "startswith", "C:\\W"), XM) == 'action_process_image_path in ("C:\\W*")'
    assert render_xql(Cond("process.image", "endswith", "\\x.exe"), XM) == 'action_process_image_path in ("*\\x.exe")'


def test_xql_negation():
    assert render_xql(Cond("process.command_line", "eq", "a", True), XM) == 'action_process_image_command_line != "a"'
    assert render_xql(Cond("process.command_line", "contains", "a", True), XM) == \
        'action_process_image_command_line not contains "a"'
    assert render_xql(Cond("process.image", "endswith", "\\x.exe", True), XM) == 'action_process_image_path not in ("*\\x.exe")'


def test_xql_string_quoting():
    # Plain "..." keeps backslashes; a quote or a trailing backslash switches to a triple-quoted string with escapes.
    assert render_xql(Cond("process.command_line", "contains", '/c "x"'), XM) == \
        'action_process_image_command_line contains """/c \\"x\\""""'
    assert render_xql(Cond("process.command_line", "contains", "\\Temp\\"), XM) == \
        'action_process_image_command_line contains """\\\\Temp\\\\"""'


def test_xql_rejects_star():
    with pytest.raises(RenderError, match=r"value contains \* \(wildcard in XQL\)"):
        render_xql(Cond("process.command_line", "contains", "a*b"), XM)


def test_xql_integer_fields():
    assert render_xql(Cond("net.remote_port", "eq", "445"), XM) == "action_remote_port = 445"
    assert render_xql(Cond("net.remote_port", "eq", "445", True), XM) == "action_remote_port != 445"
    for op, value in (("eq", "http"), ("contains", "44")):
        with pytest.raises(RenderError, match="cannot be expressed on the numeric XQL field"):
            render_xql(Cond("net.remote_port", op, value), XM)


def test_xql_grouping():
    q = Or((Cond("process.image", "endswith", "\\a.exe"),
            And((Cond("process.command_line", "contains", "x"), Cond("process.command_line", "contains", "y")))))
    assert render_xql(q, XM) == ('action_process_image_path in ("*\\a.exe") or '
                                 '(action_process_image_command_line contains "x" and action_process_image_command_line contains "y")')


# ---- targets ----

def test_targets_load_last_in_edr_group():
    assert list(V)[-4:] == EDR_IDS + ["defender_xdr_kql"]
    assert (V["crowdstrike_cql"].label, V["crowdstrike_cql"].dialect) == ("CrowdStrike Falcon (CQL)", "cql")
    assert (V["cortex_xql"].label, V["cortex_xql"].dialect) == ("Cortex XDR (XQL)", "xql")
    assert (V["sentinelone_s1ql"].label, V["sentinelone_s1ql"].dialect) == ("SentinelOne (S1QL)", "s1ql")
    for vid in EDR_IDS:
        v = V[vid]
        assert (v.group, v.status, v.supported) == ("edr", "docs-only", True)
        assert v.sources and v.caveats and v.event_filters["process_start"]


@pytest.mark.parametrize("vid", EDR_IDS)
def test_fields_and_kinds_in_vocabulary(vid):
    v = V[vid]
    assert set(v.fields) <= FIELDS and set(v.event_filters) <= KINDS and set(v.field_overrides) <= KINDS
    for over in v.field_overrides.values():
        assert set(over) <= FIELDS


def test_templates_pinned():
    assert V["crowdstrike_cql"].query_template.startswith("{event_filter} {conditions} | table(")
    assert V["cortex_xql"].query_template.startswith(
        "config case_sensitive = false | dataset = xdr_data | filter agent_os_type = ENUM.AGENT_OS_WINDOWS and "
        "{event_filter} and {conditions} |")


def test_cortex_process_start_uses_action_and_actor():
    over = V["cortex_xql"].field_overrides["process_start"]
    assert over["process.image"] == "action_process_image_path"
    assert over["parent.image"] == "actor_process_image_path"
    assert V["cortex_xql"].fields["process.image"] == "actor_process_image_path"


def test_unmapped_kinds_say_not_collected():
    t, d = _sigma_det()
    for vid, kind in (("crowdstrike_cql", "winlog"), ("cortex_xql", "script_scan")):
        assert V[vid].event_filters[kind] is None
        card = compile_card(type(d)(**{**d.__dict__, "event": kind}), t.id, V[vid])
        assert card.query is None and card.unavailable_reason.startswith(f"not collected: {kind} events")


# ---- Sigma -> CQL / XQL ----

def _sigma_det():
    rep = import_sigma_folder(ROOT / "tests" / "fixtures" / "sigma", C / "sigma_taxonomy.yaml", FIELDS)
    t = next(t for t in rep.techniques if t.id == "T1053.005")
    return t, t.detections[0]


def test_sigma_converts_to_cql():
    t, d = _sigma_det()
    card = compile_card(d, t.id, V["crowdstrike_cql"])
    assert card.unavailable_reason is None
    assert card.query == (
        "#event_simpleName=/^(ProcessRollup2|SyntheticProcessRollup2)$/ event_platform=Win "
        "(ImageFileName=/\\\\schtasks\\.exe$/i and (CommandLine=/\\/create/i or CommandLine=/\\/change/i) "
        "and not ParentBaseFileName=/^svchost\\.exe$/i) "
        "| table([@timestamp, aid, ComputerName, UserName, ImageFileName, CommandLine], limit=1000)")


def test_sigma_converts_to_xql():
    t, d = _sigma_det()
    card = compile_card(d, t.id, V["cortex_xql"])
    assert card.unavailable_reason is None
    assert ('event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START and '
            '(action_process_image_path in ("*\\schtasks.exe") and '
            '(action_process_image_command_line contains "/create" or action_process_image_command_line contains "/change") '
            'and actor_process_image_path not in ("*\\svchost.exe"))') in card.query


def test_sigma_preview_lists_edr_targets():
    from artemis.app import Api
    text = (ROOT / "tests" / "fixtures" / "sigma" / "good_process_creation.yml").read_text(encoding="utf-8")
    res = Api().preview_sigma(text, None, "cortex_xql")
    assert res["errors"] == [] and res["unavailable_reason"] is None
    assert res["conversion"]["crowdstrike_cql"] == {"ok": True, "reason": None}
    assert res["conversion"]["cortex_xql"] == {"ok": True, "reason": None}
    assert res["query"].startswith("config case_sensitive = false | dataset = xdr_data")


# ---- SentinelOne S1QL 2.0 ----

SM = {"process.image": "tgt.process.image.path", "process.command_line": "tgt.process.cmdline",
      "net.remote_port": "dst.port.number"}


def test_s1ql_registered():
    assert DIALECTS["s1ql"] is render_s1ql


@pytest.mark.parametrize("op,expected", [
    ("eq", 'tgt.process.cmdline in:anycase ("a.b")'),
    ("contains", 'tgt.process.cmdline contains:anycase "a.b"'),
    ("startswith", 'tgt.process.cmdline matches "(?i)^a\\\\.b"'),
    ("endswith", 'tgt.process.cmdline matches "(?i)a\\\\.b$"')])
def test_s1ql_ops(op, expected):
    assert render_s1ql(Cond("process.command_line", op, "a.b"), SM) == expected


def test_s1ql_string_and_regex_escaping():
    # A path suffix: regex escape (\\ and \.), then string escape (every backslash doubled again).
    assert render_s1ql(Cond("process.image", "endswith", "\\cmd.exe"), SM) == \
        'tgt.process.image.path matches "(?i)\\\\\\\\cmd\\\\.exe$"'
    assert render_s1ql(Cond("process.image", "eq", 'C:\\a "b"'), SM) == \
        'tgt.process.image.path in:anycase ("C:\\\\a \\"b\\"")'
    assert render_s1ql(Cond("process.command_line", "contains", "*?"), SM) == \
        'tgt.process.cmdline contains:anycase "*?"'  # no wildcards in contains: kept literally


def test_s1ql_negation_nesting_and_numbers():
    tree = And((Cond("process.image", "endswith", "x", True),
                Or((Cond("net.remote_port", "eq", "3389"), Cond("process.command_line", "contains", "y")))))
    assert render_s1ql(tree, SM) == ('NOT (tgt.process.image.path matches "(?i)x$") AND '
                                     '(dst.port.number == 3389 OR tgt.process.cmdline contains:anycase "y")')
    assert render_s1ql(Cond("net.remote_port", "eq", "3389", True), SM) == "dst.port.number != 3389"
    with pytest.raises(RenderError, match="numeric"):
        render_s1ql(Cond("net.remote_port", "contains", "33"), SM)
    with pytest.raises(RenderError, match="line break"):
        render_s1ql(Cond("process.command_line", "contains", "a\nb"), SM)


def test_s1ql_target_process_start_uses_tgt_and_parent_src():
    v = V["sentinelone_s1ql"]
    det = And((Cond("process.image", "endswith", "\\powershell.exe"),
               Cond("parent.image", "endswith", "\\winword.exe")))

    class D:
        event, ast, title, description, false_positives, source, sigma_id = \
            "process_start", det, "t", "d", "f", "curated", None
    card = compile_card(D(), "T1059.001", v)
    assert card.query.startswith('endpoint.os == "windows" AND event.type == "Process Creation" AND (')
    assert "tgt.process.image.path matches" in card.query and "src.process.image.path matches" in card.query
    D.event = "file_change"
    D.ast = Cond("process.image", "endswith", "\\powershell.exe")
    assert "src.process.image.path matches" in compile_card(D(), "T1059.001", v).query  # the acting process
    D.event = "winlog"
    assert compile_card(D(), "T1059.001", v).unavailable_reason.startswith("not collected")
