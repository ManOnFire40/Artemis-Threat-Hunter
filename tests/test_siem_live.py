"""Run hunts on a live platform and export them: request shapes, parsing, and the security posture."""
import io
import json
import urllib.parse

import pytest

from artemis.app import Api
from artemis.siem import live
from artemis.siem.http import ConnectError

TOKEN = "SECRET-TOKEN-123"


class Fake:
    """A urlopen stand-in: routes on (method, path) and records each request."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, req):
        self.calls.append(req)
        path = urllib.parse.urlsplit(req.full_url).path
        for (method, prefix), answer in self.routes.items():
            if req.get_method() == method and path.startswith(prefix):
                body = answer(req) if callable(answer) else answer
                return io.BytesIO((body if isinstance(body, str) else json.dumps(body)).encode())
        raise AssertionError(f"unexpected {req.get_method()} {path}")


def _form(req):
    return dict(urllib.parse.parse_qsl(req.data.decode()))


def _body(req):
    return json.loads(req.data.decode())


# ---------------------------------------------------------------- run

def test_splunk_run_adds_search_head_and_window():
    lines = "\n".join(json.dumps(x) for x in [
        {"preview": True, "result": {"host": "ignored"}},
        {"preview": False, "result": {"_time": "2026-12-01", "host": "WS1", "Image": "a.exe", "_bkt": "x"}},
        {"preview": False, "result": {"_time": "2026-12-02", "host": "WS2", "CommandLine": "b"}},
    ])
    fake = Fake({("GET", "/services/server/info"): {}, ("POST", "/services/search/jobs/export"): lines})
    c = live.Connection("splunk", {"url": "https://splunk.example:8089", "token": TOKEN}, opener=fake)
    c.check()
    res = c.run('index=* EventCode=1 Image="*\\\\a.exe"', "spl", "7d", 50)
    form = _form(fake.calls[-1])
    assert form["search"].startswith("search index=*") and form["search"].endswith("| head 50")
    assert form["earliest_time"] == "-7d" and form["output_mode"] == "json"
    assert fake.calls[-1].get_header("Authorization") == f"Bearer {TOKEN}"
    assert res["columns"] == ["_time", "host", "Image", "CommandLine"]
    assert res["rows"][1] == ["2026-12-02", "WS2", "", "b"] and res["count"] == 2 and not res["truncated"]


def test_splunk_run_refuses_writing_commands_and_reports_fatal():
    fake = Fake({("POST", "/services/search/jobs/export"):
                 json.dumps({"messages": [{"type": "FATAL", "text": "Unknown search command 'foo'"}]})})
    c = live.Connection("splunk", {"url": "https://s:8089", "token": TOKEN}, opener=fake)
    with pytest.raises(ConnectError, match="writes or sends"):
        c.run("index=* | outputlookup x.csv", "spl")
    with pytest.raises(ConnectError, match="Unknown search command"):
        c.run("index=* | foo", "spl")


def test_qradar_run_replaces_window_and_adds_limit():
    seen = {}

    def start(req):
        seen["aql"] = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(req.full_url).query))["query_expression"]
        return {"search_id": "abc-1"}

    states = iter([{"status": "EXECUTE"}, {"status": "COMPLETED"}])
    fake = Fake({("POST", "/api/ariel/searches"): start,
                 ("GET", "/api/ariel/searches/abc-1/results"): {"events": [{"Time": "t", "username": "bob"}]},
                 ("GET", "/api/ariel/searches/abc-1"): lambda req: next(states)})
    c = live.Connection("qradar", {"url": "https://qradar.example", "token": TOKEN}, opener=fake)
    res = c.run("SELECT * FROM events WHERE \"Event ID\" = '1' LAST 7 DAYS", "aql", "24h", 10, sleep=lambda s: None)
    assert seen["aql"].endswith("= '1' LIMIT 10 LAST 24 HOURS")
    assert fake.calls[0].get_header("Sec") == TOKEN
    assert res["columns"] == ["Time", "username"] and res["rows"] == [["t", "bob"]]


def test_elastic_eql_and_esql():
    eql = {"hits": {"events": [{"_source": {"@timestamp": "t", "host": {"name": "h"}, "process": {
        "command_line": "x", "args": ["a", "b"]}}}]}}
    esql = {"columns": [{"name": "@timestamp"}, {"name": "host.name"}], "values": [["t", "h"]]}
    fake = Fake({("POST", "/logs-*/_eql/search"): eql, ("POST", "/_query"): esql})
    c = live.Connection("elastic", {"url": "https://es.example:9200", "token": TOKEN, "pattern": "logs-*"},
                        opener=fake)
    res = c.run('process where process.name == "x.exe"', "eql", "1h", 5)
    body = _body(fake.calls[0])
    assert body["size"] == 5 and body["filter"]["range"]["@timestamp"]["gte"] == "now-1h"
    assert res["columns"][:3] == ["@timestamp", "host.name", "process.command_line"]
    assert res["rows"][0][3] == '["a","b"]'
    res = c.run("FROM logs-* | WHERE x == 1", "esql", "30d", 7)
    assert _body(fake.calls[1])["query"].endswith("| LIMIT 7")
    assert res["rows"] == [["t", "h"]]


def test_defender_and_sentinel():
    dfn = {"schema": [{"Name": "Timestamp"}, {"Name": "DeviceName"}],
           "results": [{"Timestamp": "t", "DeviceName": "d", "Extra": 1}]}
    fake = Fake({("POST", "/v1.0/security/runHuntingQuery"): dfn})
    c = live.Connection("defender", {"token": TOKEN}, opener=fake)
    assert c.client.base == "https://graph.microsoft.com"
    res = c.run("DeviceProcessEvents | where x", "kusto", "7d", 20)
    assert _body(fake.calls[0]) == {"Query": "DeviceProcessEvents | where x\n| take 20", "Timespan": "P7D"}
    assert res["rows"] == [["t", "d"]]
    with pytest.raises(ConnectError, match="workspace ID"):
        live.Connection("sentinel", {"token": TOKEN, "workspace": "nope"})
    ws = "12345678-1234-1234-1234-123456789abc"
    sen = {"tables": [{"columns": [{"name": "TimeGenerated"}], "rows": [["t1"], ["t2"]]}]}
    fake = Fake({("POST", f"/v1/workspaces/{ws}/query"): sen})
    c = live.Connection("sentinel", {"token": TOKEN, "workspace": ws}, opener=fake)
    res = c.run("_Im_ProcessCreate | where x", "kusto", "24h", 2)
    assert _body(fake.calls[0])["timespan"] == "P1D" and res["count"] == 2 and res["truncated"]


@pytest.mark.parametrize("platform", ["splunk", "qradar", "elastic", "defender"])
def test_http_refused_and_token_required(platform):
    sent = []
    with pytest.raises(ConnectError, match="https"):
        live.Connection(platform, {"url": "http://siem.example.com", "token": TOKEN}, opener=sent.append)
    with pytest.raises(ConnectError, match="enter the"):
        live.Connection(platform, {"url": "https://siem.example.com", "token": " "})
    assert sent == []


def test_run_refuses_query_for_another_platform():
    c = live.Connection("splunk", {"url": "https://s:8089", "token": TOKEN}, opener=Fake({}))
    with pytest.raises(ConnectError, match="not for Splunk"):
        c.run("process where true", "eql")


def test_runnable_and_exportable_targets():
    assert live.run_platform("splunk_spl", "spl") == "splunk"
    assert live.run_platform("defender_xdr_kql", "kusto") == "defender"
    assert live.run_platform("sentinel_kql", "kusto") == "sentinel"
    assert live.run_platform("elastic_kql", "elastic_kql") is None
    assert live.run_platform("kata_7_1", "kata7") is None
    assert live.export_platform("elastic_kql", "elastic_kql") == "elastic"
    assert live.export_platform("crowdstrike_cql", "cql") is None


# ---------------------------------------------------------------- export

TECH = {"id": "T1059.001", "name": "PowerShell", "parent_name": "Command and Scripting Interpreter",
        "tactics": ["Execution"]}


def test_splunk_export_alert_plan_and_create():
    plan = live.export_plan("splunk_spl", "spl", "index=* EventCode=1", {
        "name": "Encoded PowerShell <x>", "kind": "alert", "schedule": "15m", "severity": "high", "enabled": False})
    form = live.payload(plan["spec"])
    assert form["name"] == "Encoded PowerShell x" and form["cron_schedule"] == "*/15 * * * *"
    assert form["disabled"] == "1" and form["alert.severity"] == "4" and form["dispatch.earliest_time"] == "-20m"
    fake = Fake({("POST", "/services/saved/searches"): {"entry": [{"name": form["name"], "id": "https://s/x"}]}})
    c = live.Connection("splunk", {"url": "https://s:8089", "token": TOKEN}, opener=fake)
    out = c.export(plan["spec"])
    assert _form(fake.calls[0]) == form and out["created"] == "alert"


def test_elastic_export_rule_with_attack_mapping():
    plan = live.export_plan("elastic_eql", "eql", "process where true", {"name": "PS", "technique": TECH},
                            "logs-*,winlogbeat-*")
    rule = live.payload(plan["spec"])
    assert rule["type"] == "eql" and rule["index"] == ["logs-*", "winlogbeat-*"] and rule["enabled"] is False
    t = rule["threat"][0]
    assert t["tactic"]["id"] == "TA0002" and t["technique"][0]["id"] == "T1059"
    assert t["technique"][0]["subtechnique"][0]["id"] == "T1059.001"
    no_kibana = live.Connection("elastic", {"url": "https://es:9200", "token": TOKEN}, opener=Fake({}))
    with pytest.raises(ConnectError, match="Kibana address"):
        no_kibana.export(plan["spec"])
    fake = Fake({("POST", "/api/detection_engine/rules"): {"id": "r1", "rule_id": "u1", "name": "PS"}})
    c = live.Connection("elastic", {"url": "https://es:9200", "kibana_url": "https://kibana:5601", "token": TOKEN},
                        opener=fake)
    out = c.export(plan["spec"])
    req = fake.calls[0]
    assert req.full_url == "https://kibana:5601/api/detection_engine/rules"
    assert req.get_header("Kbn-xsrf") == "true" and _body(req) == rule and out["id"] == "r1"
    esql = live.payload(live.export_plan("elastic_esql", "esql", "FROM x", {"name": "E"})["spec"])
    assert esql["type"] == "esql" and "index" not in esql
    kql = live.payload(live.export_plan("elastic_kql", "elastic_kql", "a : b", {"name": "K"})["spec"])
    assert kql["type"] == "query" and kql["language"] == "kuery"


def test_qradar_export_is_manual():
    plan = live.export_plan("qradar_aql", "aql", "SELECT 1", {"name": "Q"})
    assert plan["manual"] and plan["spec"] is None and "Save Criteria" in " ".join(plan["steps"])


# ---------------------------------------------------------------- Api: session only, confirmation required

def test_api_connect_run_export_never_store_or_return_token(tmp_path):
    lines = json.dumps({"preview": False, "result": {"host": "WS1"}})
    fake = Fake({("GET", "/services/server/info"): {}, ("POST", "/services/search/jobs/export"): lines,
                 ("POST", "/services/saved/searches"): {"entry": [{"name": "N"}]}})
    api = Api(data_dir=tmp_path)
    api._live_opener = fake
    info = api.live_info()
    assert info["targets"]["splunk_spl"]["run"] == "splunk" and info["targets"]["kata_7_1"]["run"] is None
    assert api.live_run("splunk_spl", "index=*")["need"] == "splunk"
    conn = api.live_connect("splunk", {"url": "https://s:8089", "token": TOKEN})
    assert "error" not in conn, conn
    res = api.live_run("splunk_spl", "index=* EventCode=1", "24h", 10)
    assert res["rows"] == [["WS1"]]
    plan = api.live_export_plan("splunk_spl", "index=* EventCode=1", {"name": "N", "kind": "search"})
    assert plan["preview"]["name"] == "N" and plan["plan_id"]
    assert not [c for c in fake.calls if "saved/searches" in c.full_url]  # nothing written before confirming
    assert "error" in api.live_export_confirm("not-the-plan")
    out = api.live_export_confirm(plan["plan_id"])
    assert out["created"] == "search"
    assert "error" in api.live_export_confirm(plan["plan_id"])  # one confirmation creates once
    dumped = json.dumps([info, conn, res, plan, out, api.live_info()])
    assert TOKEN not in dumped
    assert not any(TOKEN in p.read_text(errors="ignore") for p in tmp_path.rglob("*") if p.is_file())
    api.live_disconnect("splunk")
    assert api.live_info()["connections"] == {}
    assert api.live_run("splunk_spl", "index=*")["need"] == "splunk"


def test_api_connect_reports_bad_token(tmp_path):
    from urllib.error import HTTPError

    def denied(req):
        raise HTTPError(req.full_url, 401, "no", {}, io.BytesIO(b"{}"))
    api = Api(data_dir=tmp_path)
    api._live_opener = denied
    res = api.live_connect("splunk", {"url": "https://s:8089", "token": TOKEN})
    assert "refused the token" in res["error"] and api.live_info()["connections"] == {}
