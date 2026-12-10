"""Microsoft Defender XDR Advanced Hunting and Microsoft Sentinel: the Kusto (KQL) renderer and both targets."""
from pathlib import Path

import pytest

from artemis.compiler import compile_card
from artemis.detection_ast import And, Cond, Not, Or
from artemis.dialects import DIALECTS, RenderError, kusto_str, render_kusto
from artemis.library import Detection
from artemis.versions import load_versions, load_vocabulary

C = Path(__file__).resolve().parent.parent / "content"
FIELDS, KINDS = load_vocabulary(C)
V = {v.id: v for v in load_versions(C)}
M = {"process.image": "FolderPath", "process.command_line": "ProcessCommandLine", "net.remote_port": "RemotePort"}


def det(event, ast):
    return Detection(title="t", description="", false_positives="", event=event, ast=ast, source="curated")


def test_registered():
    assert DIALECTS["kusto"] is render_kusto


@pytest.mark.parametrize("op,neg,expected", [
    ("eq", False, 'ProcessCommandLine =~ @"a.b"'), ("eq", True, 'ProcessCommandLine !~ @"a.b"'),
    ("contains", False, 'ProcessCommandLine contains @"a.b"'), ("contains", True, 'ProcessCommandLine !contains @"a.b"'),
    ("startswith", False, 'ProcessCommandLine startswith @"a.b"'),
    ("endswith", True, 'ProcessCommandLine !endswith @"a.b"')])
def test_ops_are_case_insensitive(op, neg, expected):
    assert render_kusto(Cond("process.command_line", op, "a.b", neg), M) == expected


def test_verbatim_strings_keep_backslashes_and_double_quotes():
    assert kusto_str('C:\\Windows\\"x"') == '@"C:\\Windows\\""x"""'
    assert render_kusto(Cond("process.image", "endswith", "\\cmd.exe"), M) == 'FolderPath endswith @"\\cmd.exe"'
    # * and ? are not wildcards in Kusto string operators: kept as they are.
    assert render_kusto(Cond("process.command_line", "contains", "*?%"), M) == 'ProcessCommandLine contains @"*?%"'
    with pytest.raises(RenderError):
        render_kusto(Cond("process.command_line", "contains", "a\nb"), M)


def test_numbers_nesting_and_negation():
    assert render_kusto(Cond("net.remote_port", "eq", "3389", True), M) == "RemotePort != 3389"
    with pytest.raises(RenderError):
        render_kusto(Cond("net.remote_port", "contains", "33"), M)
    tree = And((Cond("process.image", "endswith", "x"), Not(Or((Cond("process.command_line", "contains", "a"),
                                                                 Cond("process.command_line", "contains", "b"))))))
    assert render_kusto(tree, M) == ('FolderPath endswith @"x" and ProcessCommandLine !contains @"a" and '
                                     'ProcessCommandLine !contains @"b"')


@pytest.mark.parametrize("vid,group", [("defender_xdr_kql", "edr"), ("sentinel_kql", "siem")])
def test_targets(vid, group):
    v = V[vid]
    assert v.group == group and v.dialect == "kusto" and v.supported and v.status == "docs-only"
    assert set(v.fields) <= FIELDS and set(v.event_filters) <= KINDS
    for overrides in v.field_overrides.values():
        assert set(overrides) <= FIELDS


def test_defender_process_start_uses_new_process_and_initiating_parent():
    ast = And((Cond("process.image", "endswith", "\\powershell.exe"), Cond("parent.image", "endswith", "\\winword.exe")))
    card = compile_card(det("process_start", ast), "T1059.001", V["defender_xdr_kql"])
    assert card.query == ('DeviceProcessEvents | where (FolderPath endswith @"\\powershell.exe" and '
                          'InitiatingProcessFolderPath endswith @"\\winword.exe")')


def test_sentinel_uses_asim_and_security_event():
    card = compile_card(det("process_start", Cond("process.command_line", "contains", "sekurlsa")), "T1", V["sentinel_kql"])
    assert card.query == '_Im_ProcessCreate | where (TargetProcessCommandLine contains @"sekurlsa")'
    card = compile_card(det("winlog", And((Cond("winlog.event_id", "eq", "4625"), Cond("host.name", "eq", "dc1")))),
                        "T1", V["sentinel_kql"])
    assert card.query == 'SecurityEvent | where (EventID == 4625 and Computer =~ @"dc1")'


def test_null_override_removes_a_field_for_that_kind():
    card = compile_card(det("network", Cond("process.command_line", "contains", "x")), "T1", V["sentinel_kql"])
    assert card.query is None and "not collected" in card.unavailable_reason


def test_unmapped_kind_is_not_collected():
    card = compile_card(det("dns", Cond("dns.query", "contains", "x")), "T1", V["defender_xdr_kql"])
    assert card.query is None and card.unavailable_reason.startswith("not collected")
