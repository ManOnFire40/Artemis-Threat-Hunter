"""The rule library per platform (artemis/vendor_rules.py) and the Convert / Rule library API."""
import json

import pytest

from artemis import vendor_rules as vr
from artemis.app import Api

TARGETS = {"splunk_spl", "kata_7_1", "crowdstrike_cql", "defender_xdr_kql"}
EVENTS = {"process_start", "file_change"}


def test_save_list_update_delete(tmp_path):
    r = vr.save_rule(tmp_path, {"target_id": "splunk_spl", "title": "Encoded PowerShell",
                                "query": 'CommandLine="*-enc*"', "event": "process_start",
                                "techniques": ["t1059.001", "T1059.001"], "tags": ["ps", " ps "]}, TARGETS, EVENTS)
    assert r["id"].startswith("vr_encoded_powershell_") and r["techniques"] == ["T1059.001"] and r["tags"] == ["ps"]
    assert [x["id"] for x in vr.list_rules(tmp_path)] == [r["id"]]
    r2 = vr.save_rule(tmp_path, {**r, "title": "Encoded PS"}, TARGETS, EVENTS)
    assert r2["id"] == r["id"] and r2["created"] == r["created"] and r2["title"] == "Encoded PS"
    vr.delete_rule(tmp_path, r["id"])
    assert vr.list_rules(tmp_path) == []


@pytest.mark.parametrize("bad,msg", [
    ({"target_id": "nope", "title": "t", "query": "q"}, "unknown platform"),
    ({"target_id": "kata_7_1", "title": "", "query": "q"}, "title"),
    ({"target_id": "kata_7_1", "title": "t", "query": "  "}, "empty"),
    ({"target_id": "kata_7_1", "title": "t", "query": "q", "event": "x"}, "event kind"),
    ({"target_id": "kata_7_1", "title": "t", "query": "q", "techniques": ["X1"]}, "ATT&CK"),
])
def test_validation(tmp_path, bad, msg):
    with pytest.raises(ValueError, match=msg):
        vr.save_rule(tmp_path, bad, TARGETS, EVENTS)


def test_ids_cannot_escape_the_folder(tmp_path):
    with pytest.raises(ValueError):
        vr.delete_rule(tmp_path, "../../etc/passwd")


def test_export_import_round_trip_skips_duplicates(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    vr.save_rule(a, {"target_id": "kata_7_1", "title": "One", "query": "FileName == '*.ps1'"}, TARGETS, EVENTS)
    vr.save_rule(a, {"target_id": "splunk_spl", "title": "Two", "query": "CommandLine=*x*"}, TARGETS, EVENTS)
    doc = vr.export_doc(vr.list_rules(a))
    assert json.loads(doc)["format"] == vr.FORMAT
    res = vr.import_rules(b, [("lib.json", doc)], TARGETS, EVENTS)
    assert len(res["added"]) == 2 and res["skipped"] == 0
    res = vr.import_rules(b, [("lib.json", doc)], TARGETS, EVENTS)
    assert res["added"] == [] and res["skipped"] == 2


def test_import_plain_query_files(tmp_path):
    res = vr.import_rules(tmp_path, [("encoded_ps.kql", 'DeviceProcessEvents | where ProcessCommandLine contains "x"'),
                                     ("unknown.txt", "???"), ("pic.png", "x")], TARGETS, EVENTS,
                          detect=lambda t: "defender_xdr_kql" if "Device" in t else None)
    assert [r["title"] for r in res["added"]] == ["encoded ps"]
    assert res["added"][0]["target_id"] == "defender_xdr_kql"
    assert any("couldn't tell which platform" in e for e in res["errors"])
    assert any(".png files can't be imported" in e for e in res["errors"])


# --------------------------------------------------------------------- the API the page calls

@pytest.fixture
def api(tmp_path):
    return Api(data_dir=tmp_path / "data", dialog=lambda kind, name="": None)


def test_convert_query_api(api):
    res = api.convert_query('index=* EventCode=1 CommandLine="*-enc*"', "splunk_spl")
    assert res["event"] == "process_start" and res["neutral"] == 'process.command_line contains "-enc"'
    by = {c["target_id"]: c for c in res["results"]}
    assert "splunk_spl" not in by and len(by) == 16
    assert by["kata_7_1"]["query"] == "StartupParameters == '*-enc*'"
    assert by["kedr_8_0"]["query"] is None and by["kedr_8_0"]["unavailable_reason"]
    only = api.convert_query('CommandLine="*-enc*"', "splunk_spl", "process_start", ["sentinel_kql"])
    assert [c["target_id"] for c in only["results"]] == ["sentinel_kql"]


def test_convert_query_error_has_line_and_column(api):
    res = api.convert_query('CommandLine="*-enc*"\nAND Image="*a*b"', "splunk_spl", "process_start")
    assert "wildcard in the middle" in res["error"]
    assert (res["line"], res["column"]) == (2, 5)


def test_convert_detect(api):
    res = api.convert_detect("SELECT * FROM events WHERE \"Command\" ILIKE '%x%'")
    assert res["matches"][0]["target_id"] == "qradar_aql"


def test_library_list_convert_and_export(api, tmp_path):
    saved = api.vlib_save({"target_id": "splunk_spl", "title": "Enc", "query": 'CommandLine="*-enc*"',
                           "event": "process_start"})["rule"]
    lst = api.vlib_list("splunk_spl", "enc")
    assert lst["counts"]["splunk_spl"]["mine"] == 1 and lst["counts"]["splunk_spl"]["builtin"] > 100
    assert lst["rules"][0]["id"] == saved["id"] and any(r["kind"] == "builtin" for r in lst["rules"])
    conv = api.vlib_convert([saved], "crowdstrike_cql")
    assert conv["saved"] == 1 and "CommandLine=/-enc/i" in conv["results"][0]["query"]
    cs = api.vlib_list("crowdstrike_cql", "", include_builtin=False)["rules"]
    assert cs[0]["converted_from"]["target_id"] == "splunk_spl"
    out = tmp_path / "lib.json"
    api._dialog = lambda kind, name="": str(out)
    assert api.vlib_export(None, None)["count"] == 2
    assert len(json.loads(out.read_text(encoding="utf-8"))["rules"]) == 2


def test_library_import_detects_the_platform(api, tmp_path):
    f = tmp_path / "hunt.kql"
    f.write_text('DeviceProcessEvents | where ProcessCommandLine contains "-enc"', encoding="utf-8")
    api._dialog = lambda kind, name="": [str(f)]
    res = api.vlib_import(None)
    assert res["added"] == 1 and res["targets"] == ["defender_xdr_kql"]


def test_converting_a_rule_that_cant_be_read_reports_why(api):
    res = api.vlib_convert([{"target_id": "splunk_spl", "title": "x", "query": 'CommandLine="*a*b"'}], "kata_7_1")
    assert res["saved"] == 0 and "wildcard" in res["results"][0]["error"]
