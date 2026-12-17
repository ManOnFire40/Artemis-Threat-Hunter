"""Convert between platforms (artemis/convert.py): read a query for one target back into the neutral tree and
write it for every other target. Never widen: what can't be read exactly is refused with a reason."""
from pathlib import Path

import pytest
import yaml

from artemis import convert as cv
from artemis.compiler import compile_card
from artemis.library import load_techniques
from artemis.versions import load_versions, load_vocabulary

CONTENT = Path(__file__).resolve().parent.parent / "content"
VERSIONS = load_versions(CONTENT)
V = {v.id: v for v in VERSIONS}
ORDER = yaml.safe_load((CONTENT / "vocabulary.yaml").read_text(encoding="utf-8"))["fields"]
_vocab, _kinds = load_vocabulary(CONTENT)
TECHNIQUES, _ = load_techniques([CONTENT / "techniques"], _vocab, _kinds)
DETECTIONS = [(t.id, d) for t in TECHNIQUES for d in t.detections]


def parse(target, text, event=None):
    return cv.parse_query(text, V[target], event, ORDER)


def to(parsed, target):
    return cv.convert(parsed, V[target])


def same(a, b, dialect):
    return (a or "").lower() == (b or "").lower() if dialect == "esql" else a == b


def test_every_target_has_a_parser():
    for v in VERSIONS:
        assert v.dialect in cv.DIALECT_PARSERS, v.id


@pytest.mark.parametrize("target", sorted(V))
def test_every_built_in_query_reads_back_and_renders_the_same(target):
    """Round trip: every curated query Artemis writes for a target is read back and written again unchanged."""
    v = V[target]
    n = 0
    for tid, d in DETECTIONS:
        card = compile_card(d, tid, v)
        if not card or not card.query:
            continue
        p = cv.parse_query(card.query, v, d.event, ORDER, getattr(d, "os", None))
        assert p.event == d.event, (tid, card.query)
        again = cv.convert(p, v)
        assert same(again["query"], card.query, v.dialect), (tid, card.query, again)
        n += 1
    assert n > 50 or target == "kedr_8_0"


def test_cross_conversion_matches_the_direct_query_unless_a_field_was_ambiguous():
    """Converting A -> B gives what Artemis writes for B directly; where a source field can mean two generic
    fields the converted query says so in a note, and a field B can't hold is refused, never moved."""
    compared = differing = 0
    for tid, d in DETECTIONS[::3]:
        direct = {v.id: compile_card(d, tid, v) for v in VERSIONS}
        for src in VERSIONS:
            if not direct[src.id].query:
                continue
            p = cv.parse_query(direct[src.id].query, src, d.event, ORDER, getattr(d, "os", None))
            for dest in VERSIONS:
                out = cv.convert(p, dest)
                want = direct[dest.id].query
                if not (out["query"] and want):
                    continue
                compared += 1
                if not same(out["query"], want, src.dialect):
                    differing += 1
                    assert any("can mean" in n for n in out["notes"]), (src.id, dest.id, out["query"], want)
    assert compared > 5000
    assert differing < compared * 0.02


# --------------------------------------------------------------------- hand-written queries, per dialect

@pytest.mark.parametrize("target,text,event,neutral", [
    ("kata_7_1", "EventType == 'filechange' AND FileName == '*.ps1'", None, 'file.name endswith ".ps1"'),
    ("kata_7_1", "StartupParameters == '*-enc*' OR StartupParameters == '*-EncodedCommand*'", "process_start",
     'process.command_line contains "-enc" or process.command_line contains "-EncodedCommand"'),
    ("kata_6_1", 'StartupParameters CONTAINS "-enc" AND FileFullName !ENDS "\\svchost.exe"', "process_start",
     'process.command_line contains "-enc" and process.image not endswith "\\\\svchost.exe"'),
    ("splunk_spl", 'CommandLine=*mimikatz* OR CommandLine="*sekurlsa*"', "process_start",
     'process.command_line contains "mimikatz" or process.command_line contains "sekurlsa"'),
    ("qradar_aql", "\"Command\" ILIKE '%-enc%' AND NOT \"Process Path\" ILIKE '%\\explorer.exe'", "process_start",
     'process.command_line contains "-enc" and process.image / actor.image not endswith "\\\\explorer.exe"'),
    ("elastic_kql", "process.command_line : *mimikatz* and not process.executable : *\\\\explorer.exe",
     "process_start",
     'process.command_line contains "mimikatz" and process.image / actor.image not endswith "\\\\explorer.exe"'),
    ("elastic_kql", "process.command_line : * add *", "process_start", 'process.command_line contains " add "'),
    ("elastic_eql", 'process where event.type == "start" and process.command_line : "*-enc*"', None,
     'process.command_line contains "-enc"'),
    ("elastic_esql", 'FROM logs-* | WHERE event.code == "11" AND TO_LOWER(file.path) LIKE "*.ps1" | LIMIT 10', None,
     'file.full_name endswith ".ps1"'),
    ("crowdstrike_cql", "CommandLine=/-enc/i ImageFileName=/\\\\powershell\\.exe$/i | table([aid])", "process_start",
     'process.command_line contains "-enc" and process.image / actor.image endswith "\\\\powershell.exe"'),
    ("cortex_xql", 'action_process_image_command_line contains "-enc"', "process_start",
     'process.command_line contains "-enc"'),
    ("sentinelone_s1ql", 'tgt.process.cmdline contains:anycase "-enc" AND NOT (src.process.image.path matches '
                         '"(?i)\\\\\\\\explorer\\\\.exe$")', "process_start",
     'process.command_line contains "-enc" and parent.image not endswith "\\\\explorer.exe"'),
    ("defender_xdr_kql", 'DeviceProcessEvents | where ProcessCommandLine contains "-enc" | project Timestamp', None,
     'process.command_line contains "-enc"'),
    ("sentinel_kql", '_Im_ProcessCreate | where TargetProcessCommandLine has_any ("x") == false', None, None),
    ("kedr_8_0", "ProcessCmdline ILIKE '%-enc%'", "process_start", 'process.command_line contains "-enc"'),
])
def test_hand_written_queries(target, text, event, neutral):
    if neutral is None:
        with pytest.raises(cv.ParseError):
            parse(target, text, event)
        return
    p = parse(target, text, event)
    assert cv.neutral_text(p.ast) == neutral
    assert p.event


def test_converts_a_splunk_search_to_every_platform():
    p = parse("splunk_spl", 'index=main EventCode=1 CommandLine="*-enc*" NOT ParentImage="*\\\\explorer.exe"')
    assert p.event == "process_start" and p.detected == "filter"
    assert any("index=main was left out" in n for n in p.notes)
    assert any("EventCode=1 as the Process start event filter" in n for n in p.notes)
    assert to(p, "kata_7_1")["query"] == "StartupParameters == '*-enc*' AND ParentFileFullName != '*\\explorer.exe'"
    assert to(p, "defender_xdr_kql")["query"] == ('DeviceProcessEvents | where (ProcessCommandLine contains @"-enc" and '
                                                  'InitiatingProcessFolderPath !endswith @"\\explorer.exe")')
    cql = to(p, "crowdstrike_cql")["query"]
    assert "not ParentBaseFileName=/^explorer\\.exe$/i" in cql and "CommandLine=/-enc/i" in cql


def test_kata_versions_convert_between_each_other():
    p = parse("kata_7_1", "EventType == 'filechange' AND FileName == '*.ps1'")
    assert p.detected == "eventtype"
    assert to(p, "kata_6_1")["query"] == 'EventType = "filechange" AND FileName ENDS ".ps1"'
    back = parse("kata_5_0", to(p, "kata_5_0")["query"])
    assert to(back, "kata_7_0")["query"] == "EventType == 'filechange' AND FileName == '*.ps1'"


# --------------------------------------------------------------------- never widen

@pytest.mark.parametrize("target,text,why", [
    ("splunk_spl", 'CommandLine="*-e*c*"', "middle"),
    ("splunk_spl", "CommandLine=*", "exists"),
    ("splunk_spl", "CommandLine!=x", "NOT field=value"),
    ("splunk_spl", 'CommandLine="*x*" | stats count by host', "stats"),
    ("qradar_aql", "\"Command\" LIKE '%x%'", "case-sensitive"),
    ("qradar_aql", "\"Command\" = 'x'", "case-sensitive"),
    ("elastic_eql", 'process.command_line like "*x*"', "case-sensitive"),
    ("elastic_esql", 'process.command_line LIKE "*x*"', "TO_LOWER"),
    ("elastic_esql", 'TO_LOWER(process.command_line) LIKE "*X*"', "lower case"),
    ("crowdstrike_cql", 'CommandLine="*-enc*"', "case-sensitive"),
    ("crowdstrike_cql", "CommandLine=/-enc/", "regex"),
    ("crowdstrike_cql", "CommandLine=/a.*b/i", "regex"),
    ("crowdstrike_cql", "CommandLine=/a/i or CommandLine=/b/i and ImageFileName=/c/i", "parentheses"),
    ("defender_xdr_kql", 'DeviceProcessEvents | where ProcessCommandLine has "-enc"', "whole terms"),
    ("defender_xdr_kql", 'DeviceProcessEvents | where ProcessCommandLine == "x"', "case-sensitive"),
    ("defender_xdr_kql", 'DeviceProcessEvents | where ProcessCommandLine contains "x" | summarize count()',
     "summarize"),
    ("cortex_xql", 'dataset = xdr_data | filter action_process_image_command_line contains "x"', "case_sensitive"),
    ("sentinelone_s1ql", 'tgt.process.cmdline contains "x"', "case-sensitive"),
    ("kata_6_1", 'StartupParameters CONTAINS "a*b"', "wildcards"),
    ("splunk_spl", 'Foo="x"', "not mapped"),
])
def test_refuses_what_it_cannot_convert_exactly(target, text, why):
    with pytest.raises(cv.ParseError) as err:
        parse(target, text, "process_start")
    assert why.lower() in str(err.value).lower(), str(err.value)


def test_error_position_points_at_the_condition():
    text = 'index=* CommandLine="*a*b*"'
    with pytest.raises(cv.ParseError) as err:
        parse("splunk_spl", text, "process_start")
    assert text[err.value.pos:].startswith("CommandLine")


def test_narrowing_is_reported():
    p = parse("qradar_aql", "\"Command\" ILIKE '%vss_admin%'", "process_start")
    assert p.ast.value == "vss_admin" and any("single-character wildcard _" in n for n in p.notes)
    p = parse("crowdstrike_cql", "ImageFileName=/^(?:[a-z]:|\\\\Device\\\\HarddiskVolume\\d+)\\\\Temp\\\\/i",
              "process_start")
    assert p.ast.value == "C:\\Temp\\" and any("any drive letter" in n for n in p.notes)


def test_a_loose_event_filter_is_replaced_by_the_kind_filter_with_a_note():
    p = parse("elastic_eql", 'process where process.command_line : "*-enc*"')
    assert p.event == "process_start" and any("can be narrower" in n for n in p.notes)


def test_an_event_filter_narrower_than_artemis_is_refused():
    # ProcessRollup2 alone is narrower than Artemis' ProcessRollup2|SyntheticProcessRollup2 filter
    with pytest.raises(cv.ParseError) as err:
        parse("crowdstrike_cql", "#event_simpleName=ProcessRollup2 CommandLine=/-enc/i")
    assert "event filter" in str(err.value)


def test_only_an_event_filter_is_refused():
    with pytest.raises(cv.ParseError):
        parse("kata_7_1", "EventType == 'filechange'")


def test_no_event_kind_means_no_conversion():
    p = parse("kata_7_1", "StartupParameters == '*-enc*'")
    assert p.event is None
    assert "event kind is unknown" in to(p, "splunk_spl")["unavailable_reason"]


def test_a_field_the_destination_lacks_is_refused_not_moved():
    # Splunk TargetObject is the full registry path; KATA RegistryKey holds the key only
    p = parse("splunk_spl", 'TargetObject="*\\\\Run\\\\evil"', "registry")
    assert p.ast.field == "registry.path"
    out = to(p, "kata_7_1")
    assert out["query"] is None and "registry.path" in out["unavailable_reason"]


def test_detect_source():
    m = cv.detect_source('DeviceProcessEvents | where ProcessCommandLine contains "-enc"', VERSIONS, ORDER)
    assert m[0]["target_id"] == "defender_xdr_kql" and m[0]["event"] == "process_start"
    m = cv.detect_source("EventType == 'filechange' AND FileName == '*.ps1'", VERSIONS, ORDER)
    assert {x["target_id"] for x in m} >= {"kata_7_1", "kata_7_0"}
