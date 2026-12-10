"""Detection gap analysis: parsing deployed detections and comparing them with hunt coverage."""
import io
import json

from artemis import gaps
from artemis.app import Api
from artemis.siem import live
from tests.test_siem_live import Fake

CONF = """[default]
dispatch.earliest_time = -24h

[Encoded PowerShell T1059.001]
search = index=win EventCode=4104 \\
  | stats count
is_scheduled = 1
disabled = 0

[ES - LSASS access - Rule]
search = index=sysmon EventCode=10
action.correlationsearch.enabled = 1
action.correlationsearch.annotations = {"mitre_attack": ["T1003.001"]}
disabled = 1

[Weekly report]
search = index=* | stats count
is_scheduled = 0
"""


def test_splunk_conf_counts_alerts_only_and_reads_annotations():
    d = gaps.parse_file("savedsearches.conf", CONF)
    assert [x["name"] for x in d] == ["Encoded PowerShell T1059.001", "ES - LSASS access - Rule"]
    assert d[0]["techniques"] == ["T1059.001"] and d[0]["mapped_by"] == "name"
    assert d[1]["techniques"] == ["T1003.001"] and d[1]["mapped_by"] == "tagged" and not d[1]["enabled"]


def test_elastic_ndjson_sentinel_sigma_and_text():
    nd = "\n".join(json.dumps(r) for r in [
        {"rule_id": "a", "name": "WMI exec", "enabled": True, "type": "eql",
         "threat": [{"technique": [{"id": "T1047", "subtechnique": []}]}]},
        {"rule_id": "b", "name": "Untagged", "enabled": True},
        {"exported_count": 2}])
    d = gaps.parse_file("rules.ndjson", nd)
    assert [(x["name"], x["techniques"]) for x in d] == [("WMI exec", ["T1047"]), ("Untagged", [])]
    arm = {"resources": [{"kind": "Scheduled", "properties": {"displayName": "Kerberoast", "enabled": True,
                                                              "techniques": ["T1558"], "subTechniques": ["T1558.003"]}}]}
    d = gaps.parse_file("sentinel.json", json.dumps(arm))
    assert d[0]["source"] == "Sentinel" and d[0]["techniques"] == ["T1558", "T1558.003"]
    sig = "title: x\ntags: [attack.t1053.005, attack.persistence]\nlogsource: {product: windows}\ndetection: {s: {a: 1}, condition: s}\n"
    assert gaps.parse_file("r.yml", sig)[0]["techniques"] == ["T1053.005"]
    d = gaps.parse_file("list.csv", "name,technique\nRDP brute force,T1110\nnothing here,\n")
    assert [(x["name"], x["techniques"]) for x in d] == [("RDP brute force", ["T1110"])]


def test_analyze_categories_and_parent_rules():
    techs = [{"id": "T1059", "name": "Cmd", "tactics": ["Execution"]},
             {"id": "T1059.001", "name": "PowerShell", "tactics": ["Execution"]},
             {"id": "T1047", "name": "WMI", "tactics": ["Execution"]},
             {"id": "T1003.001", "name": "LSASS", "tactics": ["Credential Access"]},
             {"id": "T9999", "name": "Nothing", "tactics": []}]
    cov = {"T1059.001": {"curated": 2}, "T1047": {"curated": 1}, "T1003.001": {"auto": 1}}
    dets = [gaps.detection("cmd rule", ["T1059"]), gaps.detection("lsass", ["T1003.001"], enabled=False),
            gaps.detection("old", ["T9999"]), gaps.detection("no map", [])]
    res = gaps.analyze(dets, cov, techs)
    cat = {r["id"]: r["category"] for r in res["rows"]}
    assert cat == {"T1059": "alert_only", "T1059.001": "covered", "T1047": "gap", "T1003.001": "gap",
                   "T9999": "alert_only"}
    assert next(r for r in res["rows"] if r["id"] == "T1059.001")["via_parent"]
    assert res["unmapped"] == ["no map"]
    assert gaps.analyze(dets, cov, techs, include_disabled=True)["counts"]["covered"] == 2
    md = gaps.report(res, "Splunk")
    assert "## Gaps" in md and "**T1047** WMI" in md and "no map" in md


def test_live_listing_splunk_and_elastic():
    entries = {"entry": [{"name": "Alert T1047", "content": {"is_scheduled": "1", "disabled": "0"}}]}
    fake = Fake({("GET", "/services/saved/searches"): entries})
    c = live.Connection("splunk", {"url": "https://s:8089", "token": "t"}, opener=fake)
    assert c.list_detections()[0]["techniques"] == ["T1047"]
    assert "count=0" in fake.calls[0].full_url
    found = {"data": [{"rule_id": "x", "name": "R", "enabled": True,
                       "threat": [{"technique": [{"id": "T1047"}]}]}], "total": 1}
    fake = Fake({("GET", "/api/detection_engine/rules/_find"): found})
    c = live.Connection("elastic", {"url": "https://es:9200", "kibana_url": "https://k:5601", "token": "t"},
                        opener=fake)
    assert c.list_detections()[0]["techniques"] == ["T1047"]
    assert fake.calls[0].full_url.startswith("https://k:5601/")


def test_api_gap_flow(tmp_path):
    api = Api(data_dir=tmp_path, dialog=lambda kind, name="": [str(tmp_path / "savedsearches.conf")]
              if kind == "open_many" else str(tmp_path / "gaps.md"))
    (tmp_path / "savedsearches.conf").write_text(CONF, encoding="utf-8")
    got = api.gap_import()
    assert len(got["detections"]) == 2 and got["files"][0]["count"] == 2
    res = api.gap_analyze("splunk_spl", got["detections"])
    assert sum(res["counts"].values()) == len(res["rows"]) and res["counts"]["gap"] > 0
    assert next(r for r in res["rows"] if r["id"] == "T1059.001")["category"] == "covered"
    assert api.gap_report("splunk_spl", got["detections"])["path"].endswith("gaps.md")
    assert "Detection gap analysis" in (tmp_path / "gaps.md").read_text(encoding="utf-8")
    assert "error" in api.gap_import("no technique ids here")
    assert api.gap_live("splunk")["need"] == "splunk"
