"""Scheduled hunts, attack simulation, coverage over time, team mode, detection-as-code, IOC enrichment, customer
POC mode, Linux/macOS/cloud hunts and the two fixes (Norway, Home AI tile) that came with them."""
import io
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from artemis import atomic, coverage_history as covhist, dac, enrich, intel_targets, schedule as sched, team
from artemis.app import Api

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"


class FakeConn:
    def __init__(self, results):
        self.results, self.calls = list(results), []

    def run(self, query, dialect, window, limit):
        self.calls.append((query, dialect, window, limit))
        r = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(r, Exception):
            raise r
        return r


def _res(rows, cols=("host", "user")):
    return {"columns": list(cols), "rows": [list(r) for r in rows], "count": len(rows), "truncated": False, "label": "Splunk"}


def _api(tmp_path, **kw):
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    saved = {}

    def dialog(kind, name=""):
        p = tmp_path / (name or "folder")
        saved["path"] = p
        return p
    api = Api(data_dir=data, dialog=kw.get("dialog", dialog))
    return api, data, saved


# ------------------------------------------------------------------ scheduled hunts

def test_schedule_validation_and_upsert(tmp_path):
    with pytest.raises(ValueError, match="name"):
        sched.upsert(tmp_path, {"query": "x", "target_id": "splunk_spl"})
    with pytest.raises(ValueError, match="HH:MM"):
        sched.upsert(tmp_path, {"title": "a", "query": "x", "target_id": "splunk_spl", "time": "25:00"})
    with pytest.raises(ValueError, match="platform"):
        sched.upsert(tmp_path, {"title": "a", "query": "x", "target_id": "nope"}, {"splunk_spl"})
    with pytest.raises(ValueError, match="day"):
        sched.upsert(tmp_path, {"title": "a", "query": "x", "target_id": "splunk_spl", "days": ["xyz"]})
    h = sched.upsert(tmp_path, {"title": "Encoded PS", "query": "index=x", "target_id": "splunk_spl", "time": "03:30",
                                "days": ["sun", "mon"], "technique_id": "t1059.001"})
    assert h["days"] == ["mon", "sun"] and h["technique_id"] == "T1059.001" and h["window"] == "24h"
    h2 = sched.upsert(tmp_path, {**h, "title": "Renamed"})
    assert h2["id"] == h["id"] and len(sched.load(tmp_path)["hunts"]) == 1
    sched.delete(tmp_path, h["id"])
    assert sched.load(tmp_path)["hunts"] == []
    with pytest.raises(ValueError):
        sched.delete(tmp_path, h["id"])


def test_schedule_due_by_time_day_and_last_run(tmp_path):
    h = sched.upsert(tmp_path, {"title": "a", "query": "q", "target_id": "splunk_spl", "time": "02:00",
                                "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]})
    local = datetime(2026, 12, 16, 1, 59).astimezone()
    assert sched.due([h], local) == []
    later = datetime(2026, 12, 16, 2, 1).astimezone()
    assert [x["id"] for x in sched.due([h], later)] == [h["id"]]
    ran = {**h, "last_run": sched._iso(later)}
    assert sched.due([ran], later + timedelta(hours=3)) == []
    off = {**h, "enabled": False}
    assert sched.due([off], later) == []


def test_schedule_run_counts_only_new_rows_and_summary(tmp_path):
    h = sched.upsert(tmp_path, {"title": "LSASS", "query": "q", "target_id": "splunk_spl"})
    calls = []

    def runner(target, query, window, limit):
        calls.append((target, window, limit))
        return _res([("ws1", "a"), ("ws2", "b")]) if len(calls) == 1 else _res([("ws1", "a"), ("ws3", "c")])
    r1 = sched.run_one(tmp_path, h["id"], runner, now=datetime.now(timezone.utc) - timedelta(seconds=5))
    assert (r1["count"], r1["new"], r1["new_rows"]) == (2, 2, [0, 1])
    r2 = sched.run_one(tmp_path, h["id"], runner, now=datetime.now(timezone.utc) - timedelta(seconds=2))
    assert (r2["count"], r2["new"], r2["new_rows"]) == (2, 1, [1])
    s = sched.summary(tmp_path)
    assert s["new_hits"] == 3 and s["with_new"] == 1 and s["runs"] == 2 and s["lines"][0]["runs"] == 2
    assert sched.get_run(tmp_path, s["lines"][0]["file"])["title"] == "LSASS"
    md = sched.markdown(s, {"splunk_spl": "Splunk SIEM (SPL)"})
    assert "LSASS" in md and "Splunk SIEM (SPL)" in md
    sched.mark_read(tmp_path)
    assert sched.summary(tmp_path)["runs"] == 0
    with pytest.raises(ValueError):
        sched.get_run(tmp_path, "../../etc/passwd")


def test_schedule_failed_and_skipped_runs_are_recorded(tmp_path):
    h = sched.upsert(tmp_path, {"title": "x", "query": "q", "target_id": "splunk_spl"})

    def bad(*a):
        raise RuntimeError("401 unauthorized")
    rec = sched.run_one(tmp_path, h["id"], bad)
    assert rec["status"] == "error" and "401" in rec["error"]

    def skip(*a):
        raise sched.Skipped("not connected")
    rec = sched.run_one(tmp_path, h["id"], skip, now=datetime.now(timezone.utc) + timedelta(seconds=3))
    assert rec["status"] == "skipped"
    assert sched.load(tmp_path)["hunts"][0]["last_status"] == "skipped"


def test_schedule_env_connection_and_task_command():
    assert sched.env_connection_options("splunk", {}) is None
    o = sched.env_connection_options("sentinel", {"ARTEMIS_SENTINEL_TOKEN": " t ", "ARTEMIS_SENTINEL_WORKSPACE": "w",
                                                   "ARTEMIS_SENTINEL_VERIFY": "0"})
    assert o == {"token": "t", "url": "", "workspace": "w", "verify": False}
    t = sched.task_command("C:\\Python\\python.exe", at="02:15")
    assert "schtasks /Create" in t["windows"] and "/ST 02:15" in t["windows"] and "--run-scheduled" in t["windows"]
    assert t["cron"].startswith("15 2 * * *")


def test_api_schedule_flow_with_fake_connection_and_case(tmp_path):
    api, data, _ = _api(tmp_path)
    saved = api.schedule_save({"title": "Encoded PS", "query": "index=sysmon EventCode=1", "target_id": "splunk_spl",
                               "technique_id": "T1059.001"})["hunt"]
    lst = api.schedule_list()
    assert lst["hunts"][0]["connected"] is False and "windows" in lst["task"]
    assert api.schedule_run_now(saved["id"])["need"] == "splunk"
    tick = api.schedule_tick()
    assert tick.get("error") is None
    api._live["splunk"] = FakeConn([_res([("ws1", "alice"), ("ws2", "bob")])])
    run = api.schedule_run_now(saved["id"])["run"]
    assert run["new"] == 2
    summ = api.schedule_summary()["summary"]
    assert summ["new_hits"] == 2
    case = api.schedule_to_case(summ["lines"][0]["file"])["case"]
    assert case["name"].startswith("Scheduled hunt") and case["evidence"]
    assert api.schedule_summary_export("md")["path"].endswith(".md")
    assert api.schedule_summary_export("pdf")["path"].endswith(".pdf")
    assert (tmp_path / "scheduled-hunts-summary.pdf").read_bytes()[:5] == b"%PDF-"
    assert api.schedule_mark_read()["summary"]["runs"] == 0
    assert api.schedule_delete(saved["id"]) == {"ok": True}


def test_cli_run_scheduled_uses_environment(tmp_path, monkeypatch):
    from artemis import __main__ as cli
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path / "d"))
    for p in sched.ENV_PLATFORMS:
        monkeypatch.delenv(f"ARTEMIS_{p.upper()}_TOKEN", raising=False)
    api = Api(data_dir=tmp_path / "d")
    api.schedule_save({"title": "x", "query": "index=a", "target_id": "splunk_spl", "time": "00:00"})
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    code = cli._run_scheduled(True)
    assert code in (0, 1)
    assert "x" in out.getvalue()


# ------------------------------------------------------------------ attack simulation

ATOMIC_YAML = """
credential-access:
  T1003.001:
    technique: {}
    display_name: 'OS Credential Dumping: LSASS Memory'
    atomic_tests:
    - name: Dump LSASS.exe Memory using ProcDump
      auto_generated_guid: 0be2230c-9ab3-4ac2-8826-3199b9a0ebf8
      description: Dumps lsass.
      supported_platforms: [windows]
      executor: {name: command_prompt, elevation_required: true, command: 'procdump.exe -accepteula -ma lsass.exe out.dmp',
                 cleanup_command: 'del out.dmp'}
    - name: Linux thing
      auto_generated_guid: 11111111-2222-3333-4444-555555555555
      supported_platforms: [linux]
      executor: {name: sh, command: 'echo hi'}
  T1003:
    display_name: OS Credential Dumping
    atomic_tests: []
"""


def test_atomic_index_tests_and_invoke():
    idx = atomic.build_index(ATOMIC_YAML)
    assert list(idx["techniques"]) == ["T1003.001"]
    res = atomic.tests_for(idx, "t1003.001")
    assert res["count"] == 2
    t = res["groups"][0]["tests"][0]
    assert t["invoke"]["run"] == "Invoke-AtomicTest T1003.001 -TestGuids 0be2230c-9ab3-4ac2-8826-3199b9a0ebf8"
    assert t["elevation"] and t["platform_labels"] == ["Windows"]
    assert atomic.tests_for(idx, "T1003.001", "linux")["count"] == 1
    parent = atomic.tests_for(idx, "T1003")
    assert parent["count"] == 2   # a parent lists its sub-techniques' tests
    with pytest.raises(ValueError):
        atomic.tests_for(idx, "lsass")
    with pytest.raises(ValueError):
        atomic.build_index("just text")


def test_shipped_atomic_index_loads():
    idx = atomic.load_index(CONTENT)
    assert len(idx["techniques"]) > 200
    assert atomic.tests_for(idx, "T1059.001")["count"] > 5


def test_atomic_record_status_window(tmp_path):
    with pytest.raises(ValueError):
        atomic.record(tmp_path, {"technique_id": "T1003.001", "result": "maybe"})
    a = atomic.record(tmp_path, {"technique_id": "T1003.001", "result": "missed", "target_id": "splunk_spl"})
    b = atomic.record(tmp_path, {"technique_id": "T1003.001", "result": "caught", "target_id": "splunk_spl",
                                 "test_guid": "0be2230c-9ab3-4ac2-8826-3199b9a0ebf8"})
    st = atomic.status(tmp_path, "splunk_spl")["T1003.001"]
    assert st["result"] == "caught" and st["missed"] == 1 and st["tests"] == [b["test_guid"]]
    assert atomic.status(tmp_path, "qradar_aql") == {}
    atomic.delete_validation(tmp_path, a["id"])
    assert len(atomic.list_validations(tmp_path)) == 1
    now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
    assert atomic.window_for("2026-12-17T11:30:00Z", now) == "1h"
    assert atomic.window_for("2026-12-16T13:00:00Z", now) == "24h"
    assert atomic.window_for("2026-12-12T13:00:00Z", now) == "7d"
    assert atomic.window_for("2026-11-30T13:00:00Z", now) == "30d"
    assert atomic.window_for(None, now) == "24h"


def test_api_atomic_check_live_and_update(tmp_path):
    api, data, _ = _api(tmp_path)
    t = api.atomic_tests("T1003.001", "splunk_spl")
    assert t["count"] > 0 and t["cards"] and t["checks"] == []
    entry = {"mode": "live", "technique_id": "T1003.001", "target_id": "splunk_spl", "query": t["cards"][0]["query"],
             "ran_at": (datetime.now(timezone.utc) - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    assert api.atomic_check(entry)["need"] == "connection"
    conn = FakeConn([_res([("lab-ws01", "admin")])])
    api._live["splunk"] = conn
    res = api.atomic_check(entry)
    assert res["check"]["result"] == "caught" and res["check"]["hits"] == 1 and conn.calls[0][2] == "1h"
    conn.results = [_res([])]
    assert api.atomic_check(entry)["check"]["result"] == "missed"
    ov = api.atomic_overview("splunk_spl")
    assert ov["missed"] == 1 and ov["rows"][0]["technique_id"] == "T1003.001"

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    api._atomic_opener = lambda req, timeout: Resp(ATOMIC_YAML.encode())
    up = api.atomic_update()
    assert up == {"techniques": 1, "tests": 2}
    assert api.atomic_overview()["index"]["updated_copy"] is True
    assert api.atomic_tests("T1059.001", "splunk_spl")["count"] == 0   # the updated copy now wins


# ------------------------------------------------------------------ coverage over time

def test_coverage_history_months_new_and_lost(tmp_path):
    cat = [{"id": "T1", "tactics": ["Execution"]}, {"id": "T2", "tactics": ["Execution", "Persistence"]},
           {"id": "T3", "tactics": ["Impact"]}]
    covhist.take(tmp_path, {"p": {"label": "P", "covered": ["T1"]}}, cat, when=datetime(2026, 10, 5, tzinfo=timezone.utc))
    covhist.take(tmp_path, {"p": {"label": "P", "covered": ["T1", "T2"]}}, cat, {"p": ["T2"]},
                 when=datetime(2026, 11, 5, tzinfo=timezone.utc))
    covhist.take(tmp_path, {"p": {"label": "P", "covered": ["T2", "T3"]}}, cat, when=datetime(2026, 12, 5, tzinfo=timezone.utc))
    h = covhist.history(tmp_path, "p", cat)
    assert [m["month"] for m in h["months"]] == ["2026-10", "2026-11", "2026-12"]
    assert h["months"][1]["new"] == ["T2"] and h["months"][1]["validated"] == 1
    assert h["months"][2]["new"] == ["T3"] and h["months"][2]["lost"] == ["T1"]
    assert h["months"][1]["by_tactic"] == {"Execution": 2, "Persistence": 1}
    csv = covhist.csv_text(h)
    assert csv.splitlines()[0].startswith('"month"') and "2026-12" in csv
    kinds = [b[0] for b in covhist.blocks(h, "P", {"T3": "Data Destruction"})]
    assert "heat" in kinds and "tiles" in kinds
    assert covhist.history(tmp_path, "other", cat)["months"] == []


def test_api_coverage_history_snapshot_and_reports(tmp_path):
    api, data, saved = _api(tmp_path)
    h = api.coverage_history("splunk_spl")
    assert len(h["months"]) == 1 and h["months"][0]["covered"] > 50 and h["label"].startswith("Splunk")
    assert api.coverage_snapshot()["month"] == h["months"][0]["month"]
    for fmt, magic in (("pdf", b"%PDF-"), ("md", b"# ATT&CK coverage"), ("csv", b'"month"')):
        res = api.coverage_report("splunk_spl", fmt)
        assert "error" not in res, res
        assert Path(res["path"]).read_bytes()[:len(magic)] == magic


# ------------------------------------------------------------------ IOC enrichment

class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _opener(calls):
    def op(req, timeout):
        url = req.full_url
        calls.append((url, dict(req.header_items())))
        if "virustotal" in url:
            return _Resp(json.dumps({"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "harmless": 30},
                                                             "meaningful_name": "eicar.com"}}}).encode())
        if "abuseipdb" in url:
            return _Resp(json.dumps({"data": {"abuseConfidenceScore": 90, "totalReports": 12, "isTor": True}}).encode())
        if "shodan" in url:
            return _Resp(json.dumps({"ports": [22, 443], "vulns": ["CVE-2024-1"], "org": "Example"}).encode())
        raise AssertionError(url)
    return op


def test_enrich_lookups_private_ips_and_cache(tmp_path):
    calls = []
    inds = [{"kind": "md5", "value": "44d88612fea8a8f36de82e1278abb02f"}, {"kind": "ip", "value": "10.1.2.3"},
            {"kind": "ip", "value": "203.0.113.9"}, {"kind": "ip", "value": "198.51.100.7"}]
    keys = {"virustotal": "vk", "abuseipdb": "ak", "shodan": "sk"}
    res = enrich.enrich(inds, keys, tmp_path, opener=_opener(calls), sleep=lambda s: None)
    by = {r["value"]: r for r in res["results"]}
    assert by["10.1.2.3"]["verdict"] == "private" and not any("10.1.2.3" in c[0] for c in calls)
    assert by["44d88612fea8a8f36de82e1278abb02f"]["verdict"] == "malicious"
    # RFC 5737 documentation addresses are reserved, so they are not sent either
    assert by["203.0.113.9"]["verdict"] == "private"
    assert all(c[1].get("X-apikey") == "vk" for c in calls if "virustotal" in c[0])
    n = len(calls)
    enrich.enrich(inds, keys, tmp_path, opener=_opener(calls), sleep=lambda s: None)
    assert len(calls) == n   # second run answered from the 24-hour cache
    with pytest.raises(enrich.EnrichError):
        enrich.enrich(inds, {}, tmp_path)


def test_enrich_public_ip_all_providers_and_limit(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(enrich, "_public_ip", lambda v: True)
    inds = [{"kind": "ip", "value": f"8.8.8.{i}"} for i in range(30)]
    res = enrich.enrich(inds, {"abuseipdb": "a", "shodan": "s"}, None, opener=_opener(calls), sleep=lambda s: None)
    assert res["skipped"] == 5 and len(res["results"]) == 25
    first = res["results"][0]
    assert set(first["lookups"]) == {"abuseipdb", "shodan"} and first["verdict"] == "malicious"
    assert "Tor exit node" in first["lookups"]["abuseipdb"]["summary"]
    assert first["lookups"]["shodan"]["ports"] == [22, 443]


def test_api_enrich_keys_and_background_job(tmp_path, monkeypatch):
    api, data, _ = _api(tmp_path)
    for p in enrich.PROVIDERS.values():
        monkeypatch.delenv(p["env"], raising=False)
    assert "error" in api.enrich_set_key("virustotal", "has space")
    assert "error" in api.enrich_set_key("nope", "k")
    info = api.enrich_set_key("virustotal", "vk")
    assert [p["key"] for p in info["providers"] if p["id"] == "virustotal"] == ["session"]
    assert "vk" not in json.dumps(info)
    api._enrich_opener = _opener([])
    api.enrich_start("44d88612fea8a8f36de82e1278abb02f")
    for _ in range(100):
        prog = api.enrich_progress()
        if not prog["running"]:
            break
        import time
        time.sleep(0.05)
    assert prog["result"]["results"][0]["verdict"] == "malicious"
    assert "error" in api.enrich_start("no indicators here")


def test_more_open_link_hosts(tmp_path, monkeypatch):
    import webbrowser
    api, _, _ = _api(tmp_path)
    monkeypatch.setattr(webbrowser, "open", lambda url, new=0: True)
    assert api.more_open_link("https://www.virustotal.com/gui/file/abc") == {"ok": True}
    assert api.more_open_link("https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003/T1003.md") == {"ok": True}
    for bad in ("http://www.virustotal.com/gui/x", "https://github.com/evil/repo", "https://example.com/gui/",
                "https://www.shodan.io:8443/host/1"):
        assert "error" in api.more_open_link(bad), bad


# ------------------------------------------------------------------ team mode

def _write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_team_publish_pull_conflict_and_history(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    a, b = tmp_path / "alice", tmp_path / "bob"
    with pytest.raises(ValueError, match="name"):
        team.configure(a, str(shared), "")
    team.configure(a, str(shared), "Alice")
    team.configure(b, str(shared), "Bob")
    _write(a / "my-cases" / "c1.json", json.dumps({"name": "Phish"}))
    r = team.sync(a)
    assert [x["file"] for x in r["published"]] == ["c1.json"] and (shared / "cases" / "c1.json").exists()
    r = team.sync(b)
    assert [x["file"] for x in r["pulled"]] == ["c1.json"] and (b / "my-cases" / "c1.json").exists()
    # one side changes: it publishes, the other pulls, no conflict
    _write(b / "my-cases" / "c1.json", json.dumps({"name": "Phish v2"}))
    assert team.plan(b)["publish"] and team.sync(b)["published"]
    assert team.sync(a)["pulled"] and "v2" in (a / "my-cases" / "c1.json").read_text()
    # both change: a conflict until someone decides
    _write(a / "my-cases" / "c1.json", json.dumps({"name": "A"}))
    _write(b / "my-cases" / "c1.json", json.dumps({"name": "B"}))
    team.sync(b)
    r = team.sync(a)
    assert r["conflicts"] and team.load_config(a)["conflicts"] == ["cases/c1.json"]
    r = team.sync(a, resolve={"cases/c1.json": "theirs"})
    assert r["pulled"] and json.loads((a / "my-cases" / "c1.json").read_text())["name"] == "B"
    hist = team.history(a)
    assert hist[0]["who"] == "Bob" and {h["action"] for h in hist} == {"added", "updated"}
    assert hist[0]["kind_label"] == "Cases"


def test_team_rejects_bad_folders_and_git_mode_uses_runner(tmp_path):
    base = tmp_path / "data"
    base.mkdir()
    with pytest.raises(ValueError, match="does not exist"):
        team.configure(base, str(tmp_path / "missing"), "A")
    (base / "inner").mkdir()
    with pytest.raises(ValueError, match="inside"):
        team.configure(base, str(base / "inner"), "A")
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValueError, match="Git"):
        team.configure(base, str(repo), "A", "git")
    (repo / ".git").mkdir()
    team.configure(base, str(repo), "A", "git")
    _write(base / "my-hunts" / "h.yaml", "title: x\n")
    cmds = []

    def runner(cmd):
        cmds.append(cmd[3:])
        return 0, "ok"
    team.sync(base, git_runner=runner)
    assert cmds[0] == ["pull", "--ff-only"] and ["add", "-A"] in cmds and any("commit" in c for c in cmds)
    assert "push" not in [c[0] for c in cmds]   # never pushes on its own
    team.push(base, git_runner=runner)
    assert cmds[-1] == ["push"]


def test_api_team_sync_rebuilds_payload(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    a, _, _ = _api(tmp_path / "a")
    b, bdata, _ = _api(tmp_path / "b")
    hunt = {"technique_id": "T1059.001", "title": "Team hunt", "mode": "raw", "raw_queries": {"splunk_spl": "index=x team"}}
    assert "error" not in a.save_hunt(hunt)
    assert "error" not in a.team_setup(str(shared), "Alice")
    assert a.team_sync()["published"]
    b.team_setup(str(shared), "Bob")
    res = b.team_sync()
    assert res["pulled"] and res["payload"]["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1
    assert res["info"]["history"][0]["who"] == "Alice"
    assert b.team_leave()["config"]["folder"] == ""


# ------------------------------------------------------------------ detection-as-code

def _item(**kw):
    base = {"id": "enc-ps", "title": "Encoded PowerShell", "platform": "splunk_spl", "platform_label": "Splunk",
            "dialect": "spl", "techniques": ["T1059.001"], "query": "index=sysmon CommandLine=\"*-enc*\""}
    return {**base, **kw}


def test_dac_export_layout_check_and_stale(tmp_path):
    sigma = [{"id": "r1", "title": "My rule", "text": "title: My rule\nlogsource: {product: windows}\ndetection: {sel: {a: b}, condition: sel}\n"}]
    res = dac.export(tmp_path, [_item(), _item(id="aql", platform="qradar_aql", dialect="aql", query="SELECT * FROM events")], sigma)
    assert (tmp_path / "detections" / "splunk-spl").is_dir() and (tmp_path / "tests" / "check_detections.py").exists()
    assert (tmp_path / ".github" / "workflows" / "artemis-detections.yml").exists() and (tmp_path / ".gitlab-ci.yml").exists()
    doc = yaml.safe_load(next((tmp_path / "detections" / "splunk-spl").glob("*.yml")).read_text())
    assert doc["schema"] == "artemis-detection/1" and doc["techniques"] == ["T1059.001"]
    assert dac.check(tmp_path) == []
    again = dac.export(tmp_path, [_item()], sigma)
    assert again["unchanged"] >= 1 and any("qradar-aql" in s for s in again["stale"])
    # the standalone checker (what CI runs) fails on a broken file
    bad = tmp_path / "detections" / "splunk-spl" / "broken.yml"
    bad.write_text(yaml.safe_dump({"schema": "artemis-detection/1", "id": "enc-ps", "title": "", "platform": "splunk_spl",
                                   "techniques": ["T99"], "query": "index=x | outputlookup evil.csv"}))
    problems = dac.check(tmp_path)
    assert any("duplicate" in p.lower() or "id" in p for p in problems)
    assert any("T99" in p for p in problems)
    run = subprocess.run([sys.executable, str(tmp_path / "tests" / "check_detections.py"), str(tmp_path)],
                         capture_output=True, text=True)
    assert run.returncode != 0 and "FAIL" in run.stdout
    bad.unlink()
    run = subprocess.run([sys.executable, str(tmp_path / "tests" / "check_detections.py"), str(tmp_path)],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout


def test_dac_commit_needs_git_and_uses_runner(tmp_path):
    with pytest.raises(ValueError, match="Git"):
        dac.commit(tmp_path, "m", "a")
    (tmp_path / ".git").mkdir()
    cmds = []
    res = dac.commit(tmp_path, "Update", "Ana", git_runner=lambda c: (cmds.append(c[3:]) or (0, "1 file changed")))
    assert res["committed"] and cmds[0] == ["add", "-A"]
    res = dac.commit(tmp_path, "Update", "Ana", git_runner=lambda c: (1, "nothing to commit, working tree clean") if "commit" in c else (0, ""))
    assert res["nothing"] and not res["committed"]


def test_api_dac_export_library_hunts_and_validation(tmp_path):
    api, data, _ = _api(tmp_path)
    assert "error" not in api.vlib_save({"title": "Lib rule", "query": "index=a b=c", "target_id": "splunk_spl",
                                         "techniques": ["T1003.001"]})
    assert "error" not in api.save_hunt({"technique_id": "T1059.001", "title": "Mine", "mode": "raw",
                                         "raw_queries": {"splunk_spl": "index=x mine"}})
    atomic.record(data, {"technique_id": "T1003.001", "result": "caught", "target_id": "splunk_spl",
                         "test_guid": "0be2230c-9ab3-4ac2-8826-3199b9a0ebf8", "test_name": "ProcDump"})
    src = api.dac_sources()
    assert src["library"][0]["count"] == 1 and src["hunt_files"] == 1
    out = tmp_path / "repo"
    out.mkdir()
    res = api.dac_export(str(out), {"library": True, "hunt_targets": ["splunk_spl"], "author": "Ana"})
    assert res["detections"] == 2 and res["problems"] == [], res
    docs = [yaml.safe_load(p.read_text()) for p in (out / "detections" / "splunk-spl").glob("*.yml")]
    lib = next(d for d in docs if d["title"] == "Lib rule")
    assert lib["validation"][0]["guid"].startswith("0be2230c") and lib["author"] == "Ana"
    assert api.dac_sources()["folder"] == str(out)


# ------------------------------------------------------------------ customer POC mode

def test_api_poc_preview_and_report(tmp_path):
    api, data, _ = _api(tmp_path)
    info = api.poc_info()
    assert any(t["id"] == "splunk_spl" for t in info["targets"]) and info["catalog"]["sectors"]
    opts = {"customer": "Contoso", "target_id": "splunk_spl", "sectors": ["finance"], "countries": ["US"], "neutral": False}
    pv = api.poc_preview(opts)
    assert "error" not in pv, pv
    assert pv["title"] == "Threat hunting readiness: Contoso" and "Splunk" in pv["subtitle"]
    assert pv["summary"]["huntable"] > 50 and pv["summary"]["queries"] > 0 and pv["summary"]["actors"] > 0
    assert "## " in pv["markdown"] and "Contoso" in pv["markdown"]
    neutral = api.poc_preview({**opts, "neutral": True})
    assert "Splunk" not in neutral["subtitle"]
    rep = api.poc_report(opts, "pdf")
    assert Path(rep["path"]).read_bytes()[:5] == b"%PDF-" and Path(rep["path"]).name == "poc-contoso.pdf"
    assert "error" in api.poc_preview({**opts, "target_id": "nope"})


# ------------------------------------------------------------------ Linux, macOS and cloud hunts

def test_linux_macos_cloud_hunts_compile_where_collected(tmp_path):
    api, _, _ = _api(tmp_path)
    store = api._card_store()
    linux = store.get_cards("splunk_spl", "T1059.004")
    assert any(c.get("query") for c in linux) and any("Linux hunt" in (c.get("notes") or []) for c in linux)
    cloud = [c for c in store.get_cards("sentinel_kql", "T1078.004") if c.get("query")]
    assert cloud and any("SigninLogs" in c["query"] for c in cloud)
    aws = [c for c in store.get_cards("splunk_spl", "T1562.008") if c.get("query")]
    assert aws and "aws:cloudtrail" in aws[0]["query"]
    kata = store.get_cards("kata_7_1", "T1562.008")
    assert not any(c.get("query") for c in kata)
    okta = [c for c in store.get_cards("splunk_spl", "T1621") if c.get("query")]
    assert okta


def test_convert_round_trips_a_cloud_query(tmp_path):
    api, _, _ = _api(tmp_path)
    q = next(c["query"] for c in api._card_store().get_cards("sentinel_kql", "T1078.004") if "SigninLogs" in (c.get("query") or ""))
    res = api.convert_query(q, "sentinel_kql")
    assert "error" not in res, res
    assert res.get("event") == "signin"


# ------------------------------------------------------------------ fixes

def test_norway_country_code_is_not_false():
    t = intel_targets.load(str(CONTENT))
    assert t["countries"]["NO"]["name"] == "Norway"
    assert "False" not in t["countries"] and False not in t["countries"]
    assert any(c["code"] == "NO" for c in intel_targets.catalog(CONTENT)["countries"])
