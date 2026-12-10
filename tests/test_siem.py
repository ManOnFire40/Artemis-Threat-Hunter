"""Connect SIEM: discovery parsers, live clients (with a fake transport), mapping, profiles and the app API."""
import io
import json
import urllib.error
from pathlib import Path

import pytest
import yaml

from artemis.app import Api
from artemis.compiler import compile_card
from artemis.detection_ast import And, Cond
from artemis.siem import elastic, qradar, splunk
from artemis.siem.http import ConnectError, normalize_url
from artemis.siem.profile import build_profile, list_profiles, save_profile, suggest
from artemis.versions import load_versions, validate_target

C = Path(__file__).parent.parent / "content"
FIX = Path(__file__).parent / "fixtures" / "siem"


def _text(name):
    return (FIX / name).read_text(encoding="utf-8")


def _splunk_inv():
    return splunk.parse_csv(_text("splunk_discovery.csv"))


def _qradar_inv():
    return qradar.parse_text(_text("qradar_columns.json")).merge(qradar.parse_text(_text("qradar_counts.csv")))


def _elastic_inv():
    return elastic.parse_text(_text("elastic_field_caps.json")).merge(elastic.parse_text(_text("elastic_aggs.json")))


class _Det:
    """The parts of a detection compile_card reads."""
    def __init__(self, event, ast):
        self.event, self.ast = event, ast
        self.title = self.description = self.false_positives = "t"
        self.source, self.sigma_id = "curated", None


def _spec(profile):
    return validate_target(profile, profile["id"] + ".yaml")


# ---------------------------------------------------------------- parsers

def test_splunk_csv_sources_codes_and_fields():
    inv = _splunk_inv()
    by = {s.attrs["source"]: s for s in inv.sources}
    sysmon = by["XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"]
    assert sysmon.attrs["index"] == "win_sysmon"
    assert set(sysmon.codes) == {"1", "3", "10", "13"}
    assert "CommandLine" in sysmon.fields and "EventCode" in sysmon.fields
    assert "TargetFilename" not in sysmon.fields  # zero distinct values: not present
    assert not any(f.startswith("_") or f == splunk.COUNT_COLUMN for f in inv.fields)


def test_splunk_csv_rejects_other_files():
    with pytest.raises(ValueError, match="not the Artemis discovery result"):
        splunk.parse_csv("a,b\n1,2\n")


def test_splunk_search_has_scope_and_stats():
    q = splunk.discovery_search()
    assert q.startswith("search index=* ") and "dc(*) AS *" in q and "by index sourcetype source EventCode" in q


def test_qradar_columns_and_counts():
    inv = _qradar_inv()
    assert "Process Path" in inv.fields and "username" in inv.fields
    win = {s.id: s for s in inv.sources}["Microsoft Windows Security Event Log"]
    assert win.codes == {"1": 500, "4624": 9000, "10": 40}
    assert qradar.pick_code_field(inv.fields) == "Event ID"


def test_qradar_plain_property_list():
    inv = qradar.parse_text("Name\nProcess Path\nCommand\n")
    assert inv.fields == ["Command", "Process Path"]


def test_elastic_field_caps_skips_meta_and_objects():
    inv = elastic.parse_text(_text("elastic_field_caps.json"))
    assert "process.executable" in inv.fields
    assert "_id" not in inv.fields and "process" not in inv.fields


def test_elastic_aggs_and_dev_tools_prefix():
    inv = elastic.parse_text("# GET logs-*/_search\n" + _text("elastic_aggs.json"))
    ds = {s.id: s for s in inv.sources}["event.dataset:windows.sysmon_operational"]
    assert ds.codes == {"1": 60, "22": 40}


def test_url_rules():
    assert normalize_url("splunk:8089/") == "https://splunk:8089"
    with pytest.raises(ConnectError):
        normalize_url("https://admin:pw@splunk:8089")
    with pytest.raises(ConnectError):
        normalize_url("ftp://x")
    assert normalize_url("http://localhost:9200") == "http://localhost:9200"


@pytest.mark.parametrize("platform", ["splunk", "qradar", "elastic"])
def test_token_is_never_sent_over_plain_http(platform):
    sent = []
    mod = {"splunk": splunk, "qradar": qradar, "elastic": elastic}[platform]
    with pytest.raises(ConnectError, match="https"):
        mod.discover("http://siem.example.com:8089", "SECRET", opener=lambda req: sent.append(req))
    assert sent == []


# ---------------------------------------------------------------- mapping

def test_splunk_profile_uses_discovered_index_and_sources():
    inv = _splunk_inv()
    m = suggest(inv, "splunk_spl", C)
    assert m["kinds"]["process_start"]["status"] == "found"
    assert m["kinds"]["dns"]["status"] == "guessed"  # Sysmon is collected; no DNS event in the sample
    assert m["kinds"]["winlog"]["sources"] == ["win_sec|XmlWinEventLog|XmlWinEventLog:Security"]
    assert m["fields"]["access.target_command_line"]["value"] is None  # per-kind only, as bundled
    assert m["fields"]["dns.query"] == {"value": "QueryName", "status": "not_seen"}
    prof = build_profile("Prod", inv, m, C)
    f = prof["event_filters"]
    assert f["process_start"] == ('index="win_sysmon" sourcetype="XmlWinEventLog" '
                                  'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1')
    assert f["registry"].endswith("(EventCode=12 OR EventCode=13 OR EventCode=14)")
    assert f["script_scan"].startswith('index="win_ps"')
    assert f["console_input"] is None
    assert "index=*" not in prof["query_template"]
    card = compile_card(_Det("process_start", Cond("process.command_line", "contains", "-enc")), "T1059", _spec(prof))
    assert card.query.startswith('index="win_sysmon"') and 'CommandLine="*-enc*"' in card.query


def test_splunk_cim_names_are_matched():
    csv_text = ("index,sourcetype,source,EventCode,artemis_events,process_path,process,parent_process_path,user\n"
                "edr,crowdstrike,Sysmon-like,1,10,3,3,3,3\n")
    inv = splunk.parse_csv(csv_text)
    m = suggest(inv, "splunk_spl", C)
    assert m["fields"]["process.image"] == {"value": "process_path", "status": "matched"}
    assert m["fields"]["process.command_line"]["value"] == "process"
    prof = build_profile("CIM", inv, m, C)
    assert prof["fields"]["parent.image"] == "parent_process_path"


def test_qradar_profile_quotes_properties_and_drops_absent_ones():
    inv = _qradar_inv()
    m = suggest(inv, "qradar_aql", C)
    assert m["kinds"]["network"]["status"] == "guessed"
    prof = build_profile("HQ", inv, m, C)
    assert prof["fields"]["process.image"] == '"Process Path"'
    assert prof["fields"]["user.name"] == "username"
    assert "parent.command_line" not in prof["fields"]  # not a property in this QRadar
    assert prof["event_filters"]["registry"] == (
        "LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log' AND "
        "(\"Event ID\" = '12' OR \"Event ID\" = '13' OR \"Event ID\" = '14')")
    card = compile_card(_Det("process_start", Cond("process.image", "endswith", "\\cmd.exe")), "T1059", _spec(prof))
    assert "\"Process Path\" ILIKE '%\\cmd.exe'" in card.query
    card = compile_card(_Det("process_start", Cond("parent.command_line", "contains", "x")), "T1059", _spec(prof))
    assert card.query is None and "not collected" in card.unavailable_reason


@pytest.mark.parametrize("target", ["elastic_kql", "elastic_eql", "elastic_esql"])
def test_elastic_profiles_narrow_sysmon_ids_only(target):
    inv = _elastic_inv()
    inv.meta["index_pattern"] = "winlogbeat-*"
    m = suggest(inv, target, C)
    assert m["kinds"]["process_start"]["status"] == "kept"  # ECS category filter: kept for every data source
    prof = build_profile("Lab", inv, m, C)
    assert "windows.sysmon_operational" in prof["event_filters"]["process_access"]
    if target != "elastic_esql":
        assert "windows.sysmon_operational" not in prof["event_filters"]["process_start"]
    else:
        assert prof["query_template"].startswith("FROM winlogbeat-* |")
    assert "parent.command_line" not in prof["fields"]  # no values in the field caps
    _spec(prof)


def test_offline_without_field_list_keeps_names_unverified():
    inv = qradar.parse_text(_text("qradar_counts.csv"))
    m = suggest(inv, "qradar_aql", C)
    assert m["fields"]["process.image"] == {"value": "Process Path", "status": "unverified"}


def test_build_refuses_empty_name_and_nothing_mapped():
    inv = _splunk_inv()
    m = suggest(inv, "splunk_spl", C)
    with pytest.raises(ValueError, match="name"):
        build_profile(" ", inv, m, C)
    for k in m["kinds"].values():
        k["status"] = "off"
    with pytest.raises(ValueError, match="no event kind"):
        build_profile("x", inv, m, C)


def test_wrong_platform_result():
    with pytest.raises(ValueError, match="from splunk"):
        suggest(_splunk_inv(), "qradar_aql", C)


# ---------------------------------------------------------------- storage + loading

def test_saved_profile_is_a_target(tmp_path):
    inv = _splunk_inv()
    prof = build_profile("Prod", inv, suggest(inv, "splunk_spl", C), C)
    save_profile(tmp_path, prof)
    specs = {v.id: v for v in load_versions(C, profiles=tmp_path / "siem-profiles")}
    assert specs["env_prod_splunk_spl"].label == "Prod (SPL)" and specs["env_prod_splunk_spl"].group == "siem"
    assert list_profiles(tmp_path)[0]["platform"] == "splunk"


def test_broken_profile_is_reported_not_fatal(tmp_path):
    d = tmp_path / "siem-profiles"
    d.mkdir()
    (d / "env_bad.yaml").write_text("id: env_bad\nlabel: x\n", encoding="utf-8")
    errors = []
    ids = [v.id for v in load_versions(C, errors=errors, profiles=d)]
    assert "env_bad" not in ids and any("env_bad" in e for e in errors)


def test_profile_never_stores_the_token(tmp_path):
    api = Api(data_dir=tmp_path)
    calls = []

    def opener(req):
        calls.append(req)
        return io.BytesIO(_text("splunk_discovery.csv").encode())

    import artemis.siem.splunk as sp
    orig = sp.discover
    sp_discover = lambda **kw: orig(**kw, opener=opener)  # noqa: E731
    try:
        sp.discover = sp_discover
        res = api.siem_discover("splunk", {"url": "https://splunk.example:8089", "token": "SECRET-TOKEN",
                                           "verify": True})
    finally:
        sp.discover = orig
    assert "error" not in res, res
    req = calls[0]
    assert req.get_header("Authorization") == "Bearer SECRET-TOKEN"
    assert req.full_url == "https://splunk.example:8089/services/search/jobs/export"
    assert req.get_method() == "POST" and b"output_mode=csv" in req.data
    saved = api.siem_save("Prod", res["inventory"], res["mapping"])
    assert "error" not in saved, saved
    text = (tmp_path / "siem-profiles" / f"{saved['id']}.yaml").read_text(encoding="utf-8")
    assert "SECRET-TOKEN" not in text and "SECRET-TOKEN" not in json.dumps(res)
    assert any(v["id"] == saved["id"] for v in saved["payload"]["versions"])
    again = api.siem_save("Prod", res["inventory"], res["mapping"])
    assert "already exists" in again["error"]
    got = api.siem_get(saved["id"])
    assert got["name"] == "Prod" and got["mapping"]["target"] == "splunk_spl"
    assert "error" not in api.siem_delete(saved["id"])
    assert api.siem_info()["profiles"] == []


def _http_error(code, body):
    return urllib.error.HTTPError("https://x", code, "err", {}, io.BytesIO(json.dumps(body).encode()))


def test_live_errors_are_readable():
    def denied(req):
        raise _http_error(401, {"messages": [{"type": "WARN", "text": "call not properly authenticated"}]})
    with pytest.raises(ConnectError, match="refused the token.*not properly authenticated"):
        splunk.discover("https://s:8089", "t", opener=denied)
    with pytest.raises(ConnectError, match="token"):
        splunk.discover("https://s:8089", " ")


@pytest.mark.parametrize("wrap", [True, False])
def test_qradar_live_flow(wrap):
    calls = []
    rows = [{"Log Source Type": "Microsoft Windows Security Event Log", "Event Code": "1", "Events": 5}]
    rows = {"events": rows} if wrap else rows  # {"events": [...]}, or a bare list of rows

    def opener(req):
        calls.append((req.get_method(), req.full_url, req.get_header("Sec")))
        url = req.full_url
        if url.endswith("/api/ariel/databases/events"):
            body = json.loads(_text("qradar_columns.json"))
        elif req.get_method() == "POST":
            body = {"search_id": "abc", "status": "WAIT"}
        elif url.endswith("/results"):
            body = rows
        else:
            body = {"status": "COMPLETED"}
        return io.BytesIO(json.dumps(body).encode())

    inv = qradar.discover("https://qradar", "tok", opener=opener, sleep=lambda s: None)
    assert [c[0] for c in calls] == ["GET", "POST", "GET", "GET"]
    assert all(c[2] == "tok" for c in calls)
    assert "query_expression=SELECT" in calls[1][1] and "%22Event+ID%22" in calls[1][1]
    assert inv.sources[0].codes == {"1": 5} and "Process Path" in inv.fields


def test_elastic_live_falls_back_before_include_empty_fields():
    seen = []

    def opener(req):
        seen.append(req.full_url)
        if "_field_caps" in req.full_url and "include_empty_fields" in req.full_url:
            raise _http_error(400, {"error": {"reason": "unrecognized parameter: [include_empty_fields]"}})
        if "_field_caps" in req.full_url:
            return io.BytesIO(_text("elastic_field_caps.json").encode())
        assert req.get_header("Authorization") == "ApiKey KEY"
        assert json.loads(req.data)["size"] == 0
        return io.BytesIO(_text("elastic_aggs.json").encode())

    inv = elastic.discover("https://es:9200", "KEY", pattern="logs-*, winlogbeat-*", opener=opener)
    assert seen[0].startswith("https://es:9200/logs-*,winlogbeat-*/_field_caps?")
    assert len(seen) == 3 and inv.meta["index_pattern"] == "logs-*,winlogbeat-*"


def test_api_import_pasted_text_and_switch_target(tmp_path):
    api = Api(data_dir=tmp_path)
    res = api.siem_import("elastic", [_text("elastic_field_caps.json"), _text("elastic_aggs.json")],
                          options={"pattern": "logs-*"})
    assert "error" not in res, res
    other = api.siem_suggest(res["inventory"], "elastic_esql")
    assert other["mapping"]["target"] == "elastic_esql"
    prev = api.siem_preview("Lab", res["inventory"], other["mapping"])
    assert prev["label"] == "Lab (ES|QL)"
    assert api.siem_import("splunk", ["nope"])["error"]
    assert "Event ID" in api.siem_queries("qradar", {})["text"]
    info = api.siem_info()
    assert [p["id"] for p in info["platforms"]] == ["splunk", "qradar", "elastic"]


SIGMA = """title: Combined Sigma Rule
id: bbbbbbbb-0000-4000-8000-0000000000e5
status: test
tags:
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'combined-marker'
    condition: selection
"""


def test_environment_lives_beside_edr_targets(tmp_path):
    """A saved environment sits in the SIEM group, after the bundled SIEMs and before the EDR/XDR group, and a
    Sigma rule converts for it and for CrowdStrike / Cortex in the same session."""
    for sub in ("my-hunts", "my-yara", "my-sigma"):
        (tmp_path / sub).mkdir()
    api = Api(data_dir=tmp_path)
    res = api.siem_import("splunk", [_text("splunk_discovery.csv")])
    saved = api.siem_save("Prod", res["inventory"], res["mapping"])
    vs = saved["payload"]["versions"]
    groups = [v["group"] for v in vs]
    assert groups == sorted(groups, key=["kaspersky", "siem", "edr"].index)
    ids = [v["id"] for v in vs]
    assert ids.index("splunk_spl") < ids.index(saved["id"]) < ids.index("crowdstrike_cql")
    assert {"crowdstrike_cql", "cortex_xql"} <= set(ids)
    env = api.preview_sigma(SIGMA, None, saved["id"])
    assert env["query"].startswith('index="win_sysmon"') and "combined-marker" in env["query"]
    assert env["conversion"][saved["id"]]["ok"] and env["conversion"]["crowdstrike_cql"]["ok"]
    assert "combined-marker" in api.preview_sigma(SIGMA, None, "cortex_xql")["query"]
    hunt = {"technique_id": "T1059.001", "title": "h", "description": "", "false_positives": "", "mode": "build",
            "event": "process_start", "detection": {"sel": {"process.command_line|contains": ["-enc"]},
                                                    "condition": "sel"}}
    for target in (saved["id"], "crowdstrike_cql", "cortex_xql"):
        out = api.preview_hunt(hunt, target)
        assert "error" not in out and out["query"] and "enc" in out["query"], (target, out)
    raw = dict(hunt, mode="raw", raw_queries={saved["id"]: "index=win_sysmon x", "cortex_xql": "dataset = xdr_data"})
    raw.pop("detection")
    assert "error" not in api.save_hunt(raw)  # a pasted query may target an environment and an EDR at once


def test_profile_keeps_null_field_overrides_of_the_base(monkeypatch):
    """A base target's `field: null` override (field not available for that kind) survives tailoring."""
    import copy
    from artemis.siem import profile as prof_mod
    real = prof_mod.bundled_target

    def with_null(content_dir, target_id):
        base = copy.deepcopy(real(content_dir, target_id))
        base.setdefault("field_overrides", {}).setdefault("network", {})["process.command_line"] = None
        return base
    monkeypatch.setattr(prof_mod, "bundled_target", with_null)
    inv = _splunk_inv()
    m = suggest(inv, "splunk_spl", C)
    prof = build_profile("Prod", inv, m, C)
    assert prof["field_overrides"]["network"]["process.command_line"] is None


def test_api_without_a_prebuilt_store_knows_saved_environments(tmp_path):
    inv = _splunk_inv()
    prof = build_profile("Prod", inv, suggest(inv, "splunk_spl", C), C)
    save_profile(tmp_path, prof)
    api = Api(data_dir=tmp_path)            # no store: built on first use
    cards = api.get_cards(prof["id"], "T1047")
    assert isinstance(cards, list) and any(c["query"] for c in cards)
