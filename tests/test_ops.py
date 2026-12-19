"""Hunt playbooks, detection drift alerts, the read-only dashboard, the offline bundle, roles and the audit log."""
import json
import urllib.request
import zipfile
import io
from pathlib import Path

from artemis import audit as auditmod
from artemis import offline_bundle as offmod
from artemis.app import Api

SIEM = Path(__file__).parent / "fixtures" / "siem"


def make_api(tmp_path, dialog=None):
    data = tmp_path / "data"
    for sub in ("my-hunts", "my-yara", "my-sigma"):
        (data / sub).mkdir(parents=True, exist_ok=True)
    return Api(data_dir=data, dialog=dialog), data


def saver(tmp_path, out):
    def dialog(kind, name=""):
        if kind == "open":
            return out.get("open")
        out["path"] = str(tmp_path / (name or "out"))
        return out["path"]
    return dialog


# ------------------------------------------------------------------ playbooks

def test_playbook_run_stage_plans_outcomes_and_report(tmp_path):
    out = {}
    api, data = make_api(tmp_path, saver(tmp_path, out))
    lst = api.playbook_list()
    ids = [p["id"] for p in lst["playbooks"]]
    assert "ransomware-precursors" in ids and len(ids) >= 6
    plan = api.playbook_stage_plan("ransomware-precursors", 3, "splunk_spl")
    assert "error" not in plan, plan
    assert "Credential theft" in plan["title"] and plan["steps"] and all(s["card"]["query"] for s in plan["steps"])
    run = api.playbook_start("ransomware-precursors", "splunk_spl", "Mohamed")["run"]
    assert run["target_label"] and len(run["stages"]) == 8
    r = api.playbook_record(run["id"], 3, "hits", "lsass access from rundll32 on HOST-7")
    assert "Credential theft" in r["verdict"]
    assert "error" in api.playbook_record(run["id"], 99, "hits")
    assert "error" in api.playbook_record(run["id"], 0, "maybe")
    assert api.playbook_list()["runs"][0]["hits"] == 1
    rep = api.playbook_report(run["id"], "md")
    text = Path(rep["path"]).read_text()
    assert "Hunt playbook: Ransomware precursors" in text and "Hits found" in text and "HOST-7" in text
    # your own playbook, saved and deleted; a built-in one can't be deleted
    mine = api.playbook_save({"name": "Phishing follow-up", "stages": [{"title": "Clicks", "techniques": ["t1204.002"]}]})
    assert mine["playbook"]["id"] == "phishing-follow-up" and mine["playbook"]["stages"][0]["techniques"] == ["T1204.002"]
    assert "error" in api.playbook_save({"name": "Empty", "stages": [{"title": "x", "techniques": ["nope"]}]})
    assert "error" not in api.playbook_delete("phishing-follow-up")
    assert "error" in api.playbook_delete("ransomware-precursors")
    assert "error" not in api.playbook_run_delete(run["id"])


# ------------------------------------------------------------------ drift

def _drop_rows(text, codes):
    lines = text.splitlines()
    return "\n".join([lines[0]] + [ln for ln in lines[1:] if ln.split(",")[3] not in codes]) + "\n"


def test_drift_finds_a_stopped_source_and_names_what_depends_on_it(tmp_path):
    out = {}
    api, data = make_api(tmp_path, saver(tmp_path, out))
    base_csv = (SIEM / "splunk_discovery.csv").read_text()
    res = api.siem_import("splunk", [base_csv])
    saved = api.siem_save("Prod", res["inventory"], res["mapping"])
    pid = saved["id"]
    same = api.drift_check(pid, res["inventory"])
    assert same["ok"] and not same["findings"]
    now = api.siem_import("splunk", [_drop_rows(base_csv, {"1"})])["inventory"]
    r = api.drift_check(pid, now)
    assert not r["ok"] and r["counts"]["stopped"] >= 1
    stop = [f for f in r["findings"] if f["level"] == "stopped"][0]
    assert stop["kind"] == "process_start" and stop["hunts"] > 0
    info = api.drift_info()
    assert info["alerts"] >= 1 and info["environments"][0]["last"]["profile_id"] == pid
    assert "stopped" in Path(api.drift_report(pid)["path"]).read_text()
    # accept the new state as the baseline: the next check is clean
    assert api.drift_set_baseline(pid, now)["ok"]
    assert api.drift_check(pid, now)["ok"]
    assert len(api.drift_history(pid)["history"]) == 3
    assert "error" in api.drift_check(pid, {})


# ------------------------------------------------------------------ dashboard

def test_dashboard_snapshot_file_and_private_link(tmp_path):
    out = {}
    api, data = make_api(tmp_path, saver(tmp_path, out))
    api.gap_analyze("splunk_spl", [{"name": "Rule A", "techniques": ["T1059.001"]}])
    snap = api.dashboard_snapshot({"target_id": "splunk_spl", "org": "Acme SOC"})
    assert snap["totals"]["techniques_huntable"] > 100 and snap["tactics"] and snap["gaps"]
    assert isinstance(snap["totals"]["gaps"], int)
    html = Path(api.dashboard_save({"target_id": "splunk_spl", "org": "Acme SOC"})["path"]).read_text()
    assert "Acme SOC" in html and "<script" not in html and "default-src 'none'" in html
    assert "Top detection gaps" in html and "D3FEND" in html
    info = api.dashboard_start({"target_id": "splunk_spl"})
    try:
        assert info["running"] and info["url"].startswith("http://127.0.0.1:")
        page = urllib.request.urlopen(info["url"], timeout=5).read().decode()
        assert "Threat hunting dashboard" in page
        bad = info["url"].rsplit("/", 2)[0] + "/wrong/"
        try:
            urllib.request.urlopen(bad, timeout=5)
            raise AssertionError("a wrong path must not answer")
        except urllib.error.HTTPError as e:
            assert e.code == 404
        assert api.dashboard_info()["views"] == 1
    finally:
        api.dashboard_stop()
    assert api.dashboard_info()["running"] is False


# ------------------------------------------------------------------ offline bundle

def test_offline_bundle_round_trip_signature_and_tamper(tmp_path):
    out = {}
    src_api, src = make_api(tmp_path / "online", saver(tmp_path, out))
    (src / "malware").mkdir()
    (src / "malware" / "reports.json").write_text(json.dumps([{"id": "x", "title": "Lumma"}]))
    (src / "malware" / "config.json").write_text(json.dumps({"abusech_key": "never"}))
    (src / "threat-actors").mkdir()
    (src / "threat-actors" / "gib.json").write_text("[]")
    info = src_api.offline_info()["parts"]
    assert info["malware"]["files"] == 1 and info["actors"]["files"] == 1   # per-machine config never travels
    res = src_api.offline_export(["malware", "actors"], "shared secret", "December content")
    assert res["bytes"] > 0
    bundle = Path(res["path"]).read_bytes()
    assert b"never" not in bundle
    dst_api, dst = make_api(tmp_path / "airgap", saver(tmp_path, out))
    out["open"] = res["path"]
    assert "error" in dst_api.offline_open("wrong passphrase")
    opened = dst_api.offline_open("shared secret")
    assert opened["verified"] and set(opened["parts"]) == {"malware", "actors"}
    applied = dst_api.offline_apply(["malware"], "shared secret")
    assert applied["applied"] == {"malware": 1}
    assert json.loads((dst / "malware" / "reports.json").read_text())[0]["title"] == "Lumma"
    assert not (dst / "threat-actors").exists()
    # a changed file breaks its hash; a path outside its folder is refused
    z_in = zipfile.ZipFile(io.BytesIO(bundle))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in z_in.namelist():
            z.writestr(n, z_in.read(n) if n != "malware/reports.json" else b"[]")
    try:
        offmod.open_bundle(buf.getvalue())
        raise AssertionError("tampered bundle accepted")
    except ValueError as e:
        assert "SHA-256" in str(e)
    assert not offmod._safe("../x") and not offmod._safe("/etc/x") and offmod._safe("malware/a.json")


# ------------------------------------------------------------------ roles and audit

def test_roles_guard_changes_and_audit_chain(tmp_path, monkeypatch):
    out = {}
    api, data = make_api(tmp_path, saver(tmp_path, out))
    api.roles_whoami("Mohamed")
    assert api.roles_info()["my_role"] == "admin"            # roles off: everyone may do everything
    api.case_save({"name": "First case"})
    assert any(e["action"] == "case_save" for e in api.audit_list()["entries"])
    r = api.roles_update({"enabled": True, "people": [{"name": "Sara", "role": "viewer"}, {"name": "Ali", "role": "analyst"}]})
    assert r["enabled"] and {p["name"]: p["role"] for p in r["people"]} == {"Mohamed": "admin", "Sara": "viewer", "Ali": "analyst"}
    assert "error" in api.roles_update({"people": [{"name": "Mohamed", "role": "viewer"}]})   # keep one admin
    api.roles_whoami("Sara")
    refused = api.case_save({"name": "Viewer case"})
    assert "error" in refused and "Viewer" in refused["error"]
    assert "error" not in api.case_list() and "error" not in api.hypothesis_build("splunk_spl", ["T1059.001"])  # reading works
    assert "error" in api.roles_update({"enabled": False})
    assert api.malware_settings({})                            # a settings read is not a change
    api.roles_whoami("Ali")
    assert "error" not in api.case_save({"name": "Analyst case"})
    assert "error" in api.dashboard_start({})                  # sharing a link needs a lead
    log = api.audit_list()
    acts = [(e["user"], e["action"], e["ok"]) for e in log["entries"]]
    assert ("Sara", "case_save", False) in acts and ("Ali", "case_save", True) in acts
    assert log["verify"]["ok"]
    # editing a line breaks the hash chain
    p = data / "audit.jsonl"
    lines = p.read_text().splitlines()
    lines[1] = lines[1].replace("Mohamed", "Someone")
    p.write_text("\n".join(lines) + "\n")
    v = api.audit_verify()
    assert not v["ok"] and v["broken_at"] == 3
    csv = Path(api.audit_export()["path"]).read_text()
    assert csv.startswith("when (UTC),user,role,action")
    # an unknown user is a viewer once roles are on
    roster = auditmod.load(data)
    assert auditmod.role_of(roster, "stranger") == "viewer"
