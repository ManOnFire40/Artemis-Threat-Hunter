"""Hunt packs: export the chosen items, preview a pack with its duplicates, install it."""
import json
from pathlib import Path

import pytest
import yaml

from artemis import campaigns as campmod
from artemis import packs
from artemis.app import Api
from artemis.myhunts import export_hunt_entries, save_hunt, save_yara
from artemis.mysigma import save_sigma
from artemis.siem import splunk
from artemis.siem.profile import build_profile, list_profiles, load_profile, save_profile, suggest
from artemis.versions import load_versions, load_vocabulary

C = Path(__file__).resolve().parent.parent / "content"
VOCAB, KINDS = load_vocabulary(C)
TARGETS = {v.id for v in load_versions(C)}
FIX = Path(__file__).parent / "fixtures" / "siem"
YARA = 'rule Pack_One { strings: $a = "pack-marker" $b = "other-marker" condition: all of them }'
SIGMA = ("title: Pack whoami\nid: 99999999-2222-3333-4444-555555555555\ntags:\n  - attack.t1033\n"
         "logsource:\n  category: process_creation\n  product: windows\n"
         "detection:\n  sel:\n    Image|endswith: '\\whoami.exe'\n  condition: sel\n")


def _fill(d: Path):
    save_hunt(d / "my-hunts", {"technique_id": "T1047", "title": "WMI from Office", "description": "d",
                               "false_positives": "fp", "mode": "raw", "raw_queries": {"splunk_spl": "index=x wmic"}},
              vocabulary=VOCAB, event_kinds=KINDS, known_targets=TARGETS)
    save_yara(d / "my-yara", "T1047", YARA)
    save_sigma(d / "my-sigma", SIGMA, None)
    inv = splunk.parse_csv((FIX / "splunk_discovery.csv").read_text(encoding="utf-8"))
    inv.meta["url"] = "https://splunk.corp.example:8089"
    save_profile(d, build_profile("Prod", inv, suggest(inv, "splunk_spl", C), C))
    camp = campmod.save(d, {"name": "APT test", "actor": "APT29", "techniques": ["T1047", "T1033"]})
    campmod.set_status(d, camp["id"], "T1047", "findings", "host-17 had it")
    return camp


def test_export_picks_items_and_strips_addresses(tmp_path):
    src = tmp_path / "a"
    _fill(src)
    got = packs.contents(src)
    assert {s: len(v) for s, v in got.items()} == {"hunts": 1, "yara": 1, "sigma": 1, "siem_environments": 1,
                                                   "campaigns": 1}
    env_key = got["siem_environments"][0]["key"]
    doc, counts = packs.build(src, {"name": "Team pack", "author": "me"},
                              {"hunts": [got["hunts"][0]["key"]], "siem_environments": [env_key],
                               "campaigns": [got["campaigns"][0]["key"]]})
    assert counts == {"hunts": 1, "yara": 0, "sigma": 0, "siem_environments": 1, "campaigns": 1}
    env = doc["siem_environments"][0]["environment"]
    assert "url" not in env and "inventory" not in env and "mapping" in env
    assert doc["campaigns"][0]["techniques"] == [{"id": "T1047"}, {"id": "T1033"}]  # progress stays home
    text = packs.dump(doc)
    assert "splunk.corp.example" not in text and "host-17" not in text
    kept, _ = packs.build(src, None, None, keep_addresses=True, keep_progress=True)
    assert kept["siem_environments"][0]["environment"]["url"].startswith("https://")
    assert kept["campaigns"][0]["techniques"][0]["status"] == "findings"
    with pytest.raises(ValueError, match="at least one"):
        packs.build(src, None, {})


def test_install_into_empty_folder_then_duplicates(tmp_path):
    src, dst = tmp_path / "a", tmp_path / "b"
    _fill(src)
    doc, _ = packs.build(src, {"name": "All"}, None)
    parsed = packs.parse(packs.dump(doc))
    pv = packs.preview(dst, parsed)
    assert pv["duplicates"] == 0 and pv["pack"]["name"] == "All"
    res = packs.install(dst, parsed, None, "skip")
    assert res["errors"] == []
    assert res["installed"] == {"hunts": 1, "yara": 1, "sigma": 1, "siem_environments": 1, "campaigns": 1}
    assert [h["title"] for h in export_hunt_entries(dst / "my-hunts")] == ["WMI from Office"]
    assert len(list_profiles(dst)) == 1 and len(campmod.list_all(dst)[0]) == 1
    # Again: every item is now a duplicate.
    pv = packs.preview(dst, parsed)
    assert pv["duplicates"] == 5 and all(r["duplicate"] for rows in pv["sections"].values() for r in rows)
    res = packs.install(dst, parsed, None, "skip")
    assert sum(res["installed"].values()) == 0 and sum(res["duplicates"].values()) == 5
    res = packs.install(dst, parsed, {"siem_environments": [doc["siem_environments"][0]["id"]],
                                      "campaigns": [doc["campaigns"][0]["id"]]}, "keep_both")
    assert res["installed"]["siem_environments"] == 1 and res["installed"]["campaigns"] == 1
    assert len(list_profiles(dst)) == 2 and len(campmod.list_all(dst)[0]) == 2


def test_parse_accepts_hunts_files_and_refuses_others(tmp_path):
    doc = packs.parse("format: artemis-hunts/1\nhunts: []\nyara: []\nsiem_environments: [{id: x}]\n")
    assert doc["format"] == "artemis-hunts/1" and doc["siem_environments"] == []
    with pytest.raises(ValueError, match="not an Artemis hunt pack"):
        packs.parse("format: something/1\n")
    with pytest.raises(ValueError, match="expected a list"):
        packs.parse("format: artemis-pack/1\nhunts: {a: 1}\n")


def test_secrets_never_travel_or_install(tmp_path):
    src = tmp_path / "a"
    _fill(src)
    pid = list_profiles(src)[0]["id"]
    prof = load_profile(src, pid)
    prof["environment"]["token"] = "SECRET-TOKEN"
    prof["environment"]["api_key"] = "SECRET-KEY"
    save_profile(src, prof)
    doc, _ = packs.build(src, None, None, keep_addresses=True)
    assert "SECRET" not in packs.dump(doc)
    doc["siem_environments"][0]["environment"]["password"] = "SECRET-PW"
    dst = tmp_path / "b"
    packs.install(dst, doc, None, "skip")
    assert "SECRET" not in (dst / "siem-profiles" / f"{pid}.yaml").read_text(encoding="utf-8")


def test_api_round_trip(tmp_path):
    src, dst = tmp_path / "a", tmp_path / "b"
    _fill(src)
    out = tmp_path / "team.artemis-pack.yaml"
    api = Api(dialog=lambda kind, name="": str(out), data_dir=src)
    sec = api.pack_contents()["sections"]
    res = api.pack_export({"name": "Team"}, {"hunts": [sec["hunts"][0]["key"]]}, {})
    assert res["counts"]["hunts"] == 1 and out.is_file()
    assert yaml.safe_load(out.read_text(encoding="utf-8"))["format"] == "artemis-pack/1"
    api2 = Api(dialog=lambda kind, name="": str(out), data_dir=dst)
    assert "error" in api2.pack_install(None, "skip")  # nothing opened yet
    pv = api2.pack_open()
    assert pv["sections"]["hunts"][0]["duplicate"] is False and pv["file"] == out.name
    res = api2.pack_install(None, "skip")
    assert res["installed"]["hunts"] == 1 and "payload" in res
    assert "error" in api2.pack_open("format: nope\n")


def test_campaign_progress_keeps_hunted_dates(tmp_path):
    src, dst = tmp_path / "a", tmp_path / "b"
    _fill(src)
    when = campmod.load(src, campmod.list_all(src)[0][0]["id"])["techniques"][0]["updated"]
    assert when
    doc, _ = packs.build(src, None, {"campaigns": [campmod.list_all(src)[0][0]["id"]]}, keep_progress=True)
    packs.install(dst, packs.parse(packs.dump(doc)), None, "skip")
    t = campmod.load(dst, campmod.list_all(dst)[0][0]["id"])["techniques"][0]
    assert t["status"] == "findings" and t["updated"] == when
