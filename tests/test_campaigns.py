"""Hunt campaigns: packs of techniques with run tracking, stored in the data folder."""
import json

import pytest

from artemis import campaigns as cm
from artemis.app import Api
from artemis.bundle import build_payload, resource_path


def test_techniques_in_text():
    text = "APT29 used T1059.001 (PowerShell), t1078 and T1059.001 again; see T9999 and T1003.999. Not XT1234."
    assert cm.techniques_in_text(text) == (["T1059.001", "T1078", "T9999", "T1003.999"], [])
    assert cm.techniques_in_text(text, {"T1059.001", "T1078", "T1003"}) == (
        ["T1059.001", "T1078", "T1003"], ["T9999"])


def test_save_load_status_and_progress(tmp_path):
    camp = cm.save(tmp_path, {"name": "APT29 pack", "actor": "APT29", "techniques": ["T1059.001", "t1078", "T1078"]})
    assert camp["id"].startswith("cmp_apt29_pack_") and [t["id"] for t in camp["techniques"]] == ["T1059.001", "T1078"]
    assert cm.progress(camp) == {"todo": 2, "clean": 0, "findings": 0, "skipped": 0, "total": 2, "done": 0}
    camp = cm.set_status(tmp_path, camp["id"], "T1078", "findings", "host pc7", "kata_7_1")
    t = camp["techniques"][1]
    assert (t["status"], t["note"], t["platform"]) == ("findings", "host pc7", "kata_7_1") and t["updated"]
    # Editing keeps the recorded status of techniques that stay, adds new ones as to do.
    camp = cm.save(tmp_path, {"id": camp["id"], "name": "APT29", "techniques": ["T1078", "T1105"]})
    assert [(t["id"], t["status"]) for t in camp["techniques"]] == [("T1078", "findings"), ("T1105", "todo")]
    items, errors = cm.list_all(tmp_path)
    assert errors == [] and items[0]["name"] == "APT29" and items[0]["progress"]["done"] == 1
    cm.set_status(tmp_path, camp["id"], "T1078", "todo")
    assert cm.load(tmp_path, camp["id"])["techniques"][0]["updated"] is None
    cm.delete(tmp_path, camp["id"])
    assert cm.list_all(tmp_path) == ([], [])


@pytest.mark.parametrize("data,msg", [
    ({"name": "", "techniques": ["T1078"]}, "name"),
    ({"name": "x", "techniques": []}, "at least one"),
    ({"name": "x", "techniques": ["1078"]}, "not a technique id"),
    ({"name": "x", "techniques": [{"id": "T1078", "status": "done"}]}, "unknown status"),
])
def test_validation(tmp_path, data, msg):
    with pytest.raises(ValueError, match=msg):
        cm.save(tmp_path, data)


def test_ids_cannot_escape_the_folder(tmp_path):
    with pytest.raises(ValueError):
        cm.load(tmp_path, "../../etc/passwd")
    with pytest.raises(ValueError):
        cm.delete(tmp_path, "cmp_../x")


def test_broken_file_is_reported(tmp_path):
    (tmp_path / cm.DIR).mkdir()
    (tmp_path / cm.DIR / "cmp_bad.json").write_text("{", encoding="utf-8")
    items, errors = cm.list_all(tmp_path)
    assert items == [] and "cmp_bad.json" in errors[0]


def test_report_lists_queries():
    camp = {"name": "Pack", "actor": "X", "techniques": [
        {"id": "T1", "status": "findings", "note": "pc7", "platform": "kata_7_1", "updated": "2026-12-09T10:00:00Z"},
        {"id": "T2", "status": "todo", "note": ""}]}
    text = cm.report(camp, {"T1": "One"}, {"T1": [{"title": "Q", "query": "a == 'b'"}]}, "KATA 7.1")
    assert "# Pack" in text and "## T1 One" in text and "Status: **Findings** (on kata_7_1, 2026-12-09)" in text
    assert "```\na == 'b'\n```" in text and "_No query for this technique on KATA 7.1._" in text


def test_api_campaigns(tmp_path):
    payload, store = build_payload(resource_path("content"), None, my_dir=tmp_path)
    out = tmp_path / "sheet.md"
    api = Api(store=store, data_dir=tmp_path, dialog=lambda kind, name="": str(out))
    parsed = api.campaign_parse("Uses T1059.001 and T1003.001")
    assert [t["id"] for t in parsed["techniques"]] == ["T1059.001", "T1003.001"]
    assert parsed["techniques"][0]["name"] != "T1059.001"
    camp = api.campaign_save({"name": "Test", "techniques": ["T1059.001", "T1003.001"]})["campaign"]
    assert api.campaign_list()["campaigns"][0]["id"] == camp["id"]
    assert api.campaign_set_status(camp["id"], "T1059.001", "clean", "", "splunk_spl")["campaign"]["progress"]["clean"] == 1
    assert api.campaign_report(camp["id"], "splunk_spl") == {"path": str(out)}
    assert "index=*" in out.read_text(encoding="utf-8")
    assert api.campaign_delete(camp["id"]) == {"ok": True}
    assert "error" in api.campaign_get(camp["id"])
    assert isinstance(api.campaign_groups()["groups"], list)
