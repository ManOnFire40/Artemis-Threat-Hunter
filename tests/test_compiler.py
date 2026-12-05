from artemis.detection_ast import And, Cond, Or
from artemis.compiler import compile_all, compile_card
from artemis.library import Detection, Technique
from artemis.versions import VersionSpec


def det(event="file_change", ast=None, **kw):
    return Detection(title="t", description="d", false_positives="fp",
                     event=event, ast=ast, **kw)


def spec(id="kata_7_1", supported=True, dialect="kata7", fields=None, event_types=None, msg=None):
    return VersionSpec(
        id=id, label=id, order=1, dialect=dialect if supported else None,
        status="ok", supported=supported, unsupported_message=msg,
        event_types=event_types if event_types is not None else
        {"file_change": "filechange", "process_start": None},
        fields=fields if fields is not None else
        {"file.name": "FileName", "process.command_line": "StartupParameters",
         "registry.key": "RegistryKey"},
        sources=[])


v71 = spec()
v_without_registry = spec(id="nr", fields={"file.name": "FileName"},
                          event_types={"registry": "registrychange"})
kedr8 = spec(id="kedr_8_0", supported=False, msg="KEDR 8 unsupported")
tech = Technique("T1", "n", "execution", [det(ast=Cond("file.name", "contains", "x"))])


def test_eventtype_prefixed():
    card = compile_card(det(event="file_change", ast=Cond("file.name", "contains", "x")), "T1", v71)
    assert card.query == "EventType == 'filechange' AND FileName == '*x*'" and card.notes == []


def test_unknown_eventtype_note():
    card = compile_card(det(event="process_start", ast=Cond("process.command_line", "contains", "x")), "T1", v71)
    assert card.query == "StartupParameters == '*x*'"
    assert card.notes == ["EventType filter omitted (value not verified for this version): may also match other event types — add the event type filter in your console"]


def test_missing_event_kind_same_as_null():
    card = compile_card(det(event="network", ast=Cond("file.name", "eq", "x")), "T1", v71)
    assert "EventType" not in card.query and len(card.notes) == 1


def test_unavailable():
    card = compile_card(det(event="registry", ast=Cond("registry.key", "eq", "x")), "T1", v_without_registry)
    assert card.query is None and "not collected" in card.unavailable_reason


def test_unsupported_version_card_and_empty():
    card = compile_card(det(ast=Cond("file.name", "eq", "x")), "T1", kedr8)
    assert card.query is None and card.unavailable_reason == "KEDR 8 unsupported"
    assert compile_all([tech], [kedr8])["kedr_8_0"] == {}


def test_compile_all_and_no_mutation():
    out = compile_all([tech], [v71])
    c = out["kata_7_1"]["T1"][0]
    assert c["query"] and c["technique_id"] == "T1" and c["notes"] == []
    assert "event.type" not in v71.fields


def test_and_ast_combined():
    card = compile_card(det(ast=And((Cond("file.name", "eq", "a"), Cond("file.name", "eq", "b")))), "T1", v71)
    assert card.query.startswith("EventType == 'filechange' AND ")


# --- SIEM path ------------------------------------------------------------
from pathlib import Path  # noqa: E402

from artemis.library import load_techniques  # noqa: E402
from artemis.versions import load_versions, load_vocabulary  # noqa: E402

_C = Path(__file__).resolve().parent.parent / "content"
_fields, _kinds = load_vocabulary(_C)
_V = {v.id: v for v in load_versions(_C)}
_T = {t.id: t for t in load_techniques([_C / "techniques"], _fields, event_kinds=_kinds)[0]}


def _t1053(vid):
    return compile_card(_T["T1053.005"].detections[0], "T1053.005", _V[vid])


def test_siem_card_wraps_template():
    card = _t1053("splunk_spl")
    assert card.query.startswith("index=* sourcetype=")
    assert "EventCode=1" in card.query and 'Image="*\\\\schtasks.exe"' in card.query
    assert card.unavailable_reason is None


def test_siem_unmapped_kind_not_collected():
    d = det(event="console_input", ast=Cond("process.command_line", "contains", "x"))
    card = compile_card(d, "T1", _V["splunk_spl"])
    assert card.query is None
    assert card.unavailable_reason == "not collected: console_input events are not mapped for Splunk SIEM (SPL)"


def test_siem_conditions_always_parenthesized():
    d = det(event="process_start", ast=Cond("process.command_line", "contains", "x"))
    assert compile_card(d, "T1", _V["elastic_eql"]).query == (
        'process where event.type == "start" and (process.command_line : "*x*")')


def test_siem_unmapped_field_is_reason_not_query():
    d = det(event="process_start", ast=Cond("net.url", "contains", "x"))
    card = compile_card(d, "T1", _V["splunk_spl"])
    assert card.query is None and card.unavailable_reason == "field net.url not collected on this platform"


def test_kql_caveat_on_every_card():
    note = "Elastic KQL matches case-sensitively. Values use typical Windows casing; widen with variants if your data differs."
    assert note in _t1053("elastic_kql").notes
    unmapped_field = det(event="process_start", ast=Cond("net.url", "contains", "x"))
    unmapped_kind = det(event="console_input", ast=Cond("process.command_line", "contains", "x"))
    for d in (unmapped_field, unmapped_kind):
        card = compile_card(d, "T1", _V["elastic_kql"])
        assert card.query is None and card.notes == [note]


def test_process_access_override():
    d = det(event="process_access", ast=Cond("process.image", "endswith", "\\x.exe"))
    assert 'SourceImage="*\\\\x.exe"' in compile_card(d, "T1", _V["splunk_spl"]).query
    assert "process.executable" in compile_card(d, "T1", _V["elastic_eql"]).query


def test_card_carries_sigma_meta():
    d = det(event="process_start", ast=Cond("process.command_line", "eq", "x"),
            author="someone", level="high", status="test")
    card = compile_card(d, "T1", _V["splunk_spl"])
    assert (card.author, card.level, card.status) == ("someone", "high", "test")
    assert card.to_dict()["level"] == "high"
    plain = compile_card(det(ast=Cond("file.name", "eq", "x")), "T1", v71)
    assert (plain.author, plain.level, plain.status) == (None, None, None)


def test_kata_path_unchanged():
    # Baseline captured from the pre-SIEM compiler (commit 8551a3e).
    assert _t1053("kata_7_1").query == (
        "FileFullName == '*\\schtasks.exe' AND StartupParameters == '*/create*' AND "
        "(StartupParameters == '*powershell*' OR StartupParameters == '*cmd /c*' OR "
        "StartupParameters == '*cmd.exe /c*' OR StartupParameters == '*wscript*' OR "
        "StartupParameters == '*mshta*' OR StartupParameters == '*rundll32*' OR "
        "StartupParameters == '*regsvr32*' OR StartupParameters == '*\\AppData\\*' OR "
        "StartupParameters == '*\\Temp\\*' OR StartupParameters == '*\\ProgramData\\*' OR "
        "StartupParameters == '*\\Users\\Public\\*')")


def test_literal_star_unavailable_on_kata_with_label():
    from artemis.versions import load_versions as _lv
    vs = {v.id: v for v in _lv(Path(__file__).resolve().parent.parent / "content")}
    d = det(event="process_start", ast=Cond("process.command_line", "contains", "a*b"))
    for vid in ("kata_7_1", "kata_6_1", "kata_5_0"):
        card = compile_card(d, "T1", vs[vid])
        assert card.query is None
        assert card.unavailable_reason == f"value contains a literal * (not expressible on {vs[vid].label})"
    d2 = det(event="process_start", ast=Cond("process.command_line", "contains", "a?b"))
    card = compile_card(d2, "T1", vs["kata_7_1"])
    assert card.unavailable_reason == f"value contains a literal ? (not expressible on {vs['kata_7_1'].label})"


# --- KEDR Expert 8.0: Kaspersky-group target on the templated (event filter + template) path ---
import re  # noqa: E402

import yaml  # noqa: E402

CONTENT = Path(__file__).resolve().parent.parent / "content"
K8_NOTE = ("Escaping follows ClickHouse SQL rules (KEDR Expert 8.0 runs on OSMP/KUMA); "
           "check one query in your console.")
K8_UNMAPPED = ("not collected on KEDR Expert 8.0: event type value not documented — "
               "add it in content\\versions\\kedr_8_0.yaml beside the exe")
# Test-only EventType values (NOT real 8.0 values): prove the rendering path works once values are filled in.
K8_FIXTURE_VALUES = {
    "process_start": "TEST Process",
    "file_change": ["TEST File Create", "TEST File Modify", "TEST File Rename", "TEST File Delete"],
    "registry": ["TEST Registry Create", "TEST Registry Modify", "TEST Registry Delete", "TEST Registry Rename"],
    "network": "TEST Connection", "dns": "TEST DNS", "winlog": "TEST Windows Event Log",
    "process_access": "TEST Process Access", "injection": "TEST Code Injection",
    "wmi": ["TEST WMI Activity", "TEST WMI Consumer Register"], "pipe": ["TEST Pipe Create", "TEST Pipe Connect"],
    "console_input": "TEST Process Console Input", "script_scan": "TEST AMSI Scan",
}


def k8_fixture_override(tmp_path):
    """Copy the shipped kedr_8_0.yaml into an override folder (as beside the exe) with fixture EventType values."""
    data = yaml.safe_load((CONTENT / "versions" / "kedr_8_0.yaml").read_text(encoding="utf-8"))
    data["event_types"] = dict(K8_FIXTURE_VALUES)
    p = tmp_path / "versions" / "kedr_8_0.yaml"
    p.parent.mkdir(parents=True)
    p.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    errors = []
    v = {v.id: v for v in load_versions(CONTENT, override=tmp_path, errors=errors)}["kedr_8_0"]
    assert errors == []
    return v


def _k8_real():
    return {v.id: v for v in load_versions(CONTENT)}["kedr_8_0"]


def _curated():
    fields, kinds = load_vocabulary(CONTENT)
    return load_techniques([CONTENT / "techniques"], fields, event_kinds=kinds)[0]


def test_kedr8_real_target_every_kind_unmapped_with_exact_reason():
    v = _k8_real()
    card = compile_card(det(event="process_start", ast=Cond("process.command_line", "contains", "x")), "T1", v)
    assert card.query is None and card.unavailable_reason == K8_UNMAPPED
    assert card.notes == [K8_NOTE]


def test_kedr8_fixture_single_value_statement(tmp_path):
    v = k8_fixture_override(tmp_path)
    card = compile_card(det(event="process_start", ast=Cond("process.command_line", "contains", "-enc")), "T1", v)
    assert card.unavailable_reason is None and card.notes == [K8_NOTE]
    assert card.query == "SELECT * FROM `events` WHERE EventType = 'TEST Process' AND (ProcessCmdline ILIKE '%-enc%')"


def test_kedr8_fixture_list_value_renders_in(tmp_path):
    v = k8_fixture_override(tmp_path)
    card = compile_card(det(event="file_change", ast=Or((Cond("file.name", "endswith", ".lnk"),
                                                           Cond("file.path", "contains", "Startup")))), "T1", v)
    assert card.query == (
        "SELECT * FROM `events` WHERE EventType IN ('TEST File Create', 'TEST File Modify', 'TEST File Rename',"
        " 'TEST File Delete') AND (FileName ILIKE '%.lnk' OR FilePath ILIKE '%Startup%')")


def test_kedr8_acting_process_is_actor_not_process(tmp_path):
    v = k8_fixture_override(tmp_path)
    card = compile_card(det(event="file_change", ast=Cond("actor.image", "endswith", "\\w.exe")), "T1", v)
    assert card.query.endswith("AND (ProcessFileFullname ILIKE '%\\\\\\\\w.exe')")
    card = compile_card(det(event="file_change", ast=Cond("process.image", "endswith", "w.exe")), "T1", v)
    assert card.query is None and "process.image not collected" in card.unavailable_reason
    card = compile_card(det(event="process_start", ast=Cond("process.image", "endswith", "w.exe")), "T1", v)
    assert card.query.endswith("AND (ProcessFileFullname ILIKE '%w.exe')")


def test_kedr8_no_25_condition_limit(tmp_path):
    v = k8_fixture_override(tmp_path)
    ast = Or(tuple(Cond("process.command_line", "contains", f"v{i}") for i in range(40)))
    card = compile_card(det(event="process_start", ast=ast), "T1", v)
    assert card.unavailable_reason is None and card.query.count("ILIKE") == 40


def test_kedr8_every_curated_detection_compiles_or_refuses(tmp_path):
    for v in (_k8_real(), k8_fixture_override(tmp_path)):
        for t in _curated():
            for d in t.detections:
                card = compile_card(d, t.id, v)
                assert (card.query is None) != (card.unavailable_reason is None), (v.id, t.id, d.title)
                assert card.notes == [K8_NOTE]
                if card.query:
                    assert card.query.startswith("SELECT * FROM `events` WHERE EventType ")
                    bare = re.sub(r"'(?:\\.|[^'\\])*'", "''", card.query)  # drop string literals
                    assert bare.count("(") == bare.count(")") and "''" in bare


def test_kedr8_real_values_yield_no_queries_fixture_yields_some(tmp_path):
    real = compile_all(_curated(), [_k8_real()])["kedr_8_0"]
    assert not any(c["query"] for cards in real.values() for c in cards)
    fx = compile_all(_curated(), [k8_fixture_override(tmp_path)])["kedr_8_0"]
    assert sum(1 for cards in fx.values() if any(c["query"] for c in cards)) > 20
