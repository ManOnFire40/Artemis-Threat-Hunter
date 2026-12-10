import json
import subprocess
import sys
from pathlib import Path

from artemis.app import Api

FIX = Path(__file__).parent / "fixtures"


def test_missing_pywebview_guard():
    code = ("import sys; sys.modules['webview'] = None; "
            "from artemis.__main__ import main; sys.exit(main([]))")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode == 2
    assert r.stdout.strip() == "pywebview is not installed. Run: py -m pip install pywebview"


def test_module_imports_without_pywebview():
    r = subprocess.run([sys.executable, "-c", "import sys; sys.modules['webview']=None; import artemis.app"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_save_text_writes_utf8(tmp_path):
    target = tmp_path / "h.md"
    api = Api(dialog=lambda kind, name: (str(target),))
    res = api.save_text("h.md", "héllo – ok")
    assert res == {"path": str(target)}
    assert target.read_text(encoding="utf-8") == "héllo – ok"


def test_save_text_cancel_and_error(tmp_path):
    assert Api(dialog=lambda k, n: None).save_text("a", "b") == {"cancelled": True}
    bad = tmp_path / "missing" / "x.md"
    res = Api(dialog=lambda k, n: str(bad)).save_text("a", "b")
    assert "error" in res


def test_import_sigma_cancel():
    assert Api(dialog=lambda k, n: None).import_sigma() == {"cancelled": True}


def test_import_sigma_returns_merged_payload(tmp_path):
    folder = FIX / "sigma"
    api = Api(dialog=lambda k, n: str(folder))
    res = api.import_sigma()
    assert "error" not in res, res
    assert res["sigma"] is not None and res["sigma"]["converted"] >= 1 and "techniques" in res and "coverage" in res and "cards" not in res
    assert api._sigma is not None


def test_api_get_cards():
    api = Api(dialog=lambda k, n: str(FIX / "sigma"))
    assert api.get_cards("splunk_spl", "T1053.005")
    assert api.get_cards("kata_7_1", "T0000") == []
    k8 = api.get_cards("kedr_8_0", "T1053.005")  # supported, but every kind is unmapped (no 8.0 EventType value)
    assert k8 and all(c["query"] is None and c["unavailable_reason"].startswith(
        "not collected on KEDR Expert 8.0: event type value not documented") for c in k8)
    api.import_sigma()
    assert any(c["source"] == "auto" for c in api.get_cards("kata_7_1", "T1053.005"))


def test_api_get_cards_reports_failure():
    class Boom:
        def get_cards(self, *_):
            raise RuntimeError("store exploded")
    api = Api()
    api._store = Boom()
    assert api.get_cards("kata_7_1", "T1053.005") == {"error": "store exploded"}


# ---------------------------------------------------------------- My hunts API

import pytest  # noqa: E402

from artemis import myhunts  # noqa: E402

MINE_TEXT = "Mine build hunt"


def _build(**kw):
    h = {"technique_id": "T1059.001", "title": MINE_TEXT, "description": "d", "false_positives": "fp",
         "mode": "build", "event": "process_start",
         "detection": {"sel": {"process.command_line|contains": ["-enc"]}, "condition": "sel"}}
    h.update(kw)
    return h


def _raw(**kw):
    h = {"technique_id": "T1059.001", "title": "Raw one", "description": "", "false_positives": "",
         "mode": "raw", "raw_queries": {"splunk_spl": 'index=x "a|b" \\ é'}}
    h.update(kw)
    return h


@pytest.fixture
def mine_api(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path / "data"))
    return Api(dialog=lambda k, n: None, data_dir=myhunts.data_dir())


def test_save_hunt_updates_coverage_and_cards(mine_api):
    res = mine_api.save_hunt(_build())
    assert "error" not in res, res
    assert res["payload"]["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1
    assert res["payload"]["app"]["data_dir"]
    cards = [c for c in mine_api.get_cards("splunk_spl", "T1059.001") if c["source"] == "mine"]
    assert len(cards) == 1 and cards[0]["hunt_id"] and cards[0]["mode"] == "build"


def test_save_hunt_invalid_returns_error(mine_api):
    res = mine_api.save_hunt(_build(title=" "))
    assert "error" in res and "payload" not in res
    assert "error" in mine_api.save_hunt("not a dict")


def test_preview_hunt_percent_on_aql_refused_but_saves(mine_api):
    hunt = _build(detection={"sel": {"process.command_line|contains": ["50%"]}, "condition": "sel"})
    aql = mine_api.preview_hunt(hunt, "qradar_aql")
    assert aql["query"] is None and "%" in aql["unavailable_reason"]
    spl = mine_api.preview_hunt(hunt, "splunk_spl")
    assert spl["query"] and spl["unavailable_reason"] is None and isinstance(spl["notes"], list)
    assert list(myhunts.data_dir().joinpath("my-hunts").glob("*.yaml")) == []  # preview never writes
    saved = mine_api.save_hunt(hunt)
    assert "error" not in saved
    card = [c for c in mine_api.get_cards("qradar_aql", "T1059.001") if c["source"] == "mine"][0]
    assert "%" in card["unavailable_reason"]
    assert "mine" not in saved["payload"]["coverage"]["qradar_aql"].get("T1059.001", {})


def test_preview_hunt_raw_and_errors(mine_api):
    p = mine_api.preview_hunt(_raw(), "splunk_spl")
    assert p["query"] == 'index=x "a|b" \\ é'
    q = mine_api.preview_hunt(_raw(), "qradar_aql")
    assert q["query"] is None and q["unavailable_reason"] == "no query for this platform"
    assert "error" in mine_api.preview_hunt(_build(title=""), "splunk_spl")
    assert "error" in mine_api.preview_hunt(_build(), "no_such_target")


def test_delete_hunt_drops_coverage(mine_api):
    saved = mine_api.save_hunt(_build())
    hid = mine_api.get_cards("splunk_spl", "T1059.001")
    hid = [c for c in hid if c["source"] == "mine"][0]["hunt_id"]
    res = mine_api.delete_hunt(hid)
    assert "mine" not in res["payload"]["coverage"]["splunk_spl"].get("T1059.001", {})
    assert "warnings" not in res
    assert not [c for c in mine_api.get_cards("splunk_spl", "T1059.001") if c["source"] == "mine"]


def test_delete_hunt_warns_about_unreadable_file(mine_api):
    saved = mine_api.save_hunt(_build())
    hid = [c for c in mine_api.get_cards("splunk_spl", "T1059.001") if c["source"] == "mine"][0]["hunt_id"]
    bad = myhunts.data_dir() / "my-hunts" / "T1003.yaml"
    bad.write_text(f"hunts: [\n  hunt_id: {hid}\n", encoding="utf-8")
    res = mine_api.delete_hunt(hid)
    assert res["warnings"] and "T1003.yaml" in res["warnings"][0] and "payload" in res


def test_export_import_keep_both(tmp_path, mine_api):
    mine_api.save_hunt(_build())
    mine_api.save_hunt(_raw())
    out = tmp_path / "share.artemis-hunts.yaml"
    mine_api._dialog = lambda k, n: str(out)
    res = mine_api.export_hunts()
    assert res == {"path": str(out), "count": 2}
    res = mine_api.import_hunts("keep_both")
    assert res["imported"] == 2 and len(res["duplicates"]) == 2
    mine = [c for c in mine_api.get_cards("splunk_spl", "T1059.001") if c["source"] == "mine"]
    assert len(mine) == 4 and len({c["hunt_id"] for c in mine}) == 4
    assert res["payload"]["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 4


def test_import_replace_and_skip_never_silent(tmp_path, mine_api):
    mine_api.save_hunt(_build())
    out = tmp_path / "s.yaml"
    mine_api._dialog = lambda k, n: str(out)
    mine_api.export_hunts()
    skipped = mine_api.import_hunts("skip")
    assert skipped["imported"] == 0 and len(skipped["duplicates"]) == 1
    replaced = mine_api.import_hunts("replace")
    assert replaced["imported"] == 1 and replaced["payload"]["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1
    assert "error" in mine_api.import_hunts("bogus")


def test_import_export_cancel_and_bad_file(tmp_path, mine_api):
    mine_api._dialog = lambda k, n: None
    assert mine_api.export_hunts() == {"cancelled": True}
    assert mine_api.import_hunts("keep_both") == {"cancelled": True}
    junk = tmp_path / "junk.yaml"
    junk.write_text("nope: 1", encoding="utf-8")
    mine_api._dialog = lambda k, n: str(junk)
    res = mine_api.import_hunts("keep_both")
    assert res["imported"] == 0 and res["errors"] and "payload" in res


def test_corrupt_my_hunts_file_still_builds(mine_api):
    mine_api.save_hunt(_build())
    (myhunts.data_dir() / "my-hunts" / "T1003.yaml").write_text("hunts: [\n", encoding="utf-8")
    res = mine_api.save_hunt(_raw(technique_id="T1021.001"))
    assert any("T1003.yaml" in e for e in res["payload"]["errors"])
    assert res["payload"]["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1


def test_open_data_folder(mine_api, monkeypatch):
    import os
    import sys
    calls = []
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(os, "startfile", lambda p: calls.append(p), raising=False)
    assert mine_api.open_data_folder() == {"ok": True}
    assert calls == [str(myhunts.data_dir())]
    monkeypatch.setattr(sys, "platform", "linux")
    assert "only supported on Windows" in mine_api.open_data_folder()["error"]


def test_my_methods_never_raise(mine_api):
    bad = Api(dialog=lambda k, n: (_ for _ in ()).throw(RuntimeError("dlg")), data_dir=myhunts.data_dir())
    assert bad.export_hunts() == {"error": "dlg"}
    assert bad.import_hunts("keep_both") == {"error": "dlg"}
    assert "error" in mine_api.delete_hunt(None)


# ---------------------------------------------------------------- My YARA API

YR = 'rule Mine_Api { strings: $a = "api-marker-one" $b = "api-marker-two" condition: all of them }'


def test_api_get_yara_curated_and_unknown(mine_api):
    rules = mine_api.get_yara("T1505.003")
    assert isinstance(rules, list) and {r["source"] for r in rules} == {"curated"}
    assert mine_api.get_yara("T9999") == []
    bad = Api()
    bad._store = type("S", (), {"yara": lambda self, t: (_ for _ in ()).throw(RuntimeError("boom"))})()
    assert bad.get_yara("T1") == {"error": "boom"}


def test_api_save_and_delete_yara_round_trip(mine_api):
    before = mine_api.get_yara("T1059.001")
    res = mine_api.save_yara("T1059.001", YR)
    assert res["payload"]["yara_coverage"]["T1059.001"] == len(before) + 1
    rules = mine_api.get_yara("T1059.001")
    assert rules[0]["name"] == "Mine_Api" and rules[0]["source"] == "mine"
    assert (myhunts.data_dir() / "my-yara" / "T1059.001.yar").is_file()
    res = mine_api.delete_yara("T1059.001", "Mine_Api")
    assert res["payload"]["yara_coverage"]["T1059.001"] == len(before)
    assert [r["name"] for r in mine_api.get_yara("T1059.001")] == [r["name"] for r in before]
    assert not (myhunts.data_dir() / "my-yara" / "T1059.001.yar").exists()


def test_api_yara_errors_never_raise(mine_api):
    assert "no YARA rule" in mine_api.save_yara("T1059.001", "hello")["error"]
    assert "error" in mine_api.save_yara("../x", YR)
    assert "not found" in mine_api.delete_yara("T1059.001", "Nope")["error"]
    assert "error" in mine_api.delete_yara("T1059.001", None)
    assert "error" in Api().save_yara("T1059.001", YR)  # no data dir


def test_api_export_import_carry_yara(tmp_path, mine_api):
    mine_api.save_yara("T1059.001", YR)
    out = tmp_path / "s.yaml"
    mine_api._dialog = lambda k, n: str(out)
    assert mine_api.export_hunts() == {"path": str(out), "count": 0, "yara_count": 1}
    mine_api.delete_yara("T1059.001", "Mine_Api")
    res = mine_api.import_hunts("skip")
    assert res["yara_imported"] == 1 and mine_api.get_yara("T1059.001")[0]["name"] == "Mine_Api"
    assert res["payload"]["yara_coverage"]["T1059.001"] >= 1


def test_get_hunt_returns_stored_hunt_with_modified(mine_api):
    res = mine_api.save_hunt(_raw())
    card = [c for c in mine_api.get_cards("splunk_spl", "T1059.001") if c["source"] == "mine"][0]
    got = mine_api.get_hunt(card["hunt_id"])
    hunt = got["hunt"]
    assert hunt["raw_queries"] == {"splunk_spl": 'index=x "a|b" \\ é'} and hunt["mode"] == "raw"
    assert hunt["modified"] and hunt["hunt_id"] == card["hunt_id"]
    # editing with the loaded `modified` saves; an older `modified` is refused
    assert "error" not in mine_api.save_hunt({**hunt, "title": "Edited"}), res
    assert "reload" in mine_api.save_hunt({**hunt, "title": "Stale"})["error"]


def test_get_hunt_unknown_and_bad_input(mine_api):
    assert "error" in mine_api.get_hunt("nope")
    assert "error" in mine_api.get_hunt(None)
    assert "error" in Api().get_hunt("x")


# ---- final review item 16: preview and save honour content overrides beside the exe

@pytest.fixture
def override_api(tmp_path, monkeypatch):
    import artemis.app as app_mod
    import artemis.bundle as bundle_mod
    from pathlib import Path
    content = Path(__file__).resolve().parent.parent / "content"
    src = (content / "versions" / "kata_7_1.yaml").read_text(encoding="utf-8")
    ov = tmp_path / "override"
    (ov / "versions").mkdir(parents=True)
    (ov / "versions" / "kata_7_1.yaml").write_text(
        src.replace("process.command_line: StartupParameters", "process.command_line: OverriddenCmdField"),
        encoding="utf-8")
    (ov / "versions" / "kata_custom.yaml").write_text(
        src.replace("id: kata_7_1", "id: kata_custom").replace('label: "KATA 7.1"', 'label: "KATA custom"'),
        encoding="utf-8")
    monkeypatch.setattr(bundle_mod, "override_dir", lambda: ov)
    monkeypatch.setattr(app_mod, "override_dir", lambda: ov)
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path / "data"))
    return Api(dialog=lambda k, n: None, data_dir=myhunts.data_dir())


def test_preview_uses_override_targets(override_api):
    p = override_api.preview_hunt(_build(), "kata_7_1")
    assert "error" not in p, p
    assert "OverriddenCmdField" in p["query"]
    custom = override_api.preview_hunt(_build(), "kata_custom")
    assert "error" not in custom and custom["query"], custom


def test_save_accepts_override_target_and_matches_preview(override_api):
    res = override_api.save_hunt(_raw(raw_queries={"kata_custom": "x = 'y'"}))
    assert "error" not in res, res
    assert res["payload"]["coverage"]["kata_custom"]["T1059.001"]["mine"] == 1
    hunt = _build()
    preview = override_api.preview_hunt(hunt, "kata_7_1")["query"]
    assert "error" not in override_api.save_hunt(hunt)
    card = [c for c in override_api.get_cards("kata_7_1", "T1059.001") if c["source"] == "mine"][0]
    assert card["query"] == preview


# ---------------------------------------------------------------- Task 4: Sigma and rules library API

SG = """title: Api Sigma Rule
id: bbbbbbbb-0000-4000-8000-000000000002
status: test
license: MIT
tags:
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'api-sigma-marker'
    condition: selection
level: high
"""


def test_api_save_get_delete_sigma(mine_api):
    res = mine_api.save_sigma(SG, None, "error")
    assert "error" not in res, res
    assert res["saved"] == "bbbbbbbb-0000-4000-8000-000000000002" and res["replaced"] is False
    assert res["techniques"] == ["T1059.001"] and res["payload"]["sigma_coverage"]["T1059.001"] >= 1
    assert res["payload"]["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1
    got = mine_api.get_sigma(res["saved"])
    assert got["rule"]["text"] == SG and got["rule"]["techniques"] == ["T1059.001"]
    dup = mine_api.save_sigma(SG, None, "error")
    assert dup["duplicate"] == res["saved"] and "already stored" in dup["error"]
    both = mine_api.save_sigma(SG, None, "keep_both")
    assert both["saved"] == res["saved"] + "-2"
    # edit by storage id: the technique list given is authoritative
    edit = mine_api.save_sigma(SG.replace("api-sigma-marker", "edited-marker"), ["T1105"], "error", res["saved"])
    assert "error" not in edit, edit
    assert edit["saved"] == res["saved"] and edit["replaced"] is True and edit["techniques"] == ["T1105"]
    assert mine_api.get_sigma(res["saved"])["rule"]["techniques"] == ["T1105"]
    rows = mine_api.list_rules("sigma", "", {"source": ["mine"]})
    assert rows["total"] == 2
    assert "error" in mine_api.save_sigma(SG, None, "error", "no-such-rule")
    dl = mine_api.delete_sigma(res["saved"])
    assert "payload" in dl and "error" in mine_api.get_sigma(res["saved"])
    assert "not found" in mine_api.delete_sigma(res["saved"])["error"]


def test_api_save_sigma_flags_sigmahq_copy(mine_api, tmp_path, monkeypatch):
    import json
    from artemis.sigma_bundle import build_bundle
    from artemis.versions import load_vocabulary
    import artemis.app as app_mod
    content = Path(__file__).resolve().parent.parent / "content"
    b = build_bundle([FIX / "sigma"], content / "sigma_taxonomy.yaml", load_vocabulary(content)[0], None)
    bp = tmp_path / "sb.json"
    bp.write_text(json.dumps(b), encoding="utf-8")
    real = app_mod.build_payload
    monkeypatch.setattr(app_mod, "build_payload", lambda *a, **k: real(*a, bundle_path=bp, **k))
    text = (FIX / "sigma" / "good_process_creation.yml").read_text(encoding="utf-8")
    res = mine_api.save_sigma(text, None, "error")
    assert res["sigmahq_copy"] is True
    rows = mine_api.list_rules("sigma", "11111111-1111-4111-8111-111111111111")["items"]
    assert sorted(r["source"] for r in rows) == ["mine", "sigmahq"] and len({r["key"] for r in rows}) == 2
    assert mine_api.get_rule("sigma", "11111111-1111-4111-8111-111111111111")["rule"]["source"] == "mine"


def test_api_sigma_errors_never_raise(mine_api):
    assert "error" in mine_api.save_sigma("title: x\n", None, "error")
    assert "pick at least one technique" in mine_api.save_sigma(
        SG.replace("    - attack.t1059.001\n", "    - foo\n"), None, "error")["error"]
    assert "error" in mine_api.save_sigma(SG, ["bad"], "error")
    assert "error" in mine_api.save_sigma(SG, None, "sideways")
    assert "error" in mine_api.save_sigma(None, None, "error")
    assert "error" in mine_api.delete_sigma(None)
    assert "error" in mine_api.get_sigma("")
    assert "error" in Api().save_sigma(SG, None, "error")  # no data dir


def test_api_preview_sigma(mine_api):
    res = mine_api.preview_sigma(SG, None, "splunk_spl")
    assert res["errors"] == [] and "api-sigma-marker" in res["query"] and res["unavailable_reason"] is None
    assert res["conversion"]["splunk_spl"] == {"ok": True, "reason": None}
    assert res["conversion"]["kedr_8_0"]["ok"] is False and len(res["conversion"]) == 17
    bad = mine_api.preview_sigma("title: [unclosed\n", None, "splunk_spl")
    assert bad["errors"] and bad["errors"][0].startswith("line ") and bad["query"] is None
    skip = mine_api.preview_sigma(SG.replace("process_creation", "nope_category"), ["T1105"], "splunk_spl")
    assert skip["errors"] == [] and skip["query"] is None and "nope_category" in skip["unavailable_reason"]
    assert all(not c["ok"] for c in skip["conversion"].values())
    untagged = mine_api.preview_sigma(SG.replace("    - attack.t1059.001\n", "    - x\n"), [], "splunk_spl")
    assert untagged["query"] and untagged["errors"] == []
    assert "error" in mine_api.preview_sigma(SG, None, "no_target")
    assert "error" in mine_api.preview_sigma(None, None, "splunk_spl")


def test_api_list_and_get_rules(mine_api):
    res = mine_api.list_rules("sigma", "", {"source": ["generated"]}, "name", 0, 5)
    assert res["total"] > 50 and len(res["items"]) == 5 and all(r["source"] == "generated" for r in res["items"])
    key = res["items"][0]["key"]
    full = mine_api.get_rule("sigma", key)["rule"]
    assert full["text"] and len(full["conversion"]) == 17
    assert "error" in mine_api.get_rule("sigma", "nope")
    assert "error" in mine_api.list_rules("nope")
    assert "error" in mine_api.list_rules("sigma", "", {"level": "high"})
    assert "error" in mine_api.list_rules("sigma", "", None, "name", -1)
    y = mine_api.list_rules("yara", "Artemis_Lsass")
    assert y["total"] >= 1 and mine_api.get_rule("yara", y["items"][0]["key"])["rule"]["text"]
    bad = Api()
    bad._store = type("S", (), {"list_rules": lambda self, *a: (_ for _ in ()).throw(RuntimeError("boom"))})()
    assert bad.list_rules("sigma") == {"error": "boom"}


def test_api_download_yara_one_file(tmp_path, mine_api):
    from artemis.yara import parse_yara
    a = 'import "pe"\nrule Dl_A { condition: pe.number_of_sections > 1 }'
    b = 'import "pe"\nrule Dl_B { condition: pe.is_dll() }'
    assert "error" not in mine_api.save_yara("T1059.001", a)
    assert "error" not in mine_api.save_yara("T1105", a)  # same rule under a second technique (one library row)
    assert "error" not in mine_api.save_yara("T1105", b)
    keys = [r["key"] for r in mine_api.list_rules("yara", "Dl_")["items"]]
    lsass = mine_api.list_rules("yara", "Artemis_Lsass_Minidump_File")["items"][0]["key"]
    assert len(keys) == 2
    out = tmp_path / "rules.yar"
    mine_api._dialog = lambda k, n: str(out) if n.endswith(".yar") else None
    res = mine_api.download_rules("yara", keys + [lsass, keys[0]])
    assert res == {"saved": str(out)}
    text = out.read_text(encoding="utf-8")
    assert text.count('import "pe"') == 1 and text.startswith("//")
    assert "Artemis_Lsass_Minidump_File" in text and "DRL 1.1" in text and "mine" in text
    rules, errors = parse_yara(text, "mine")
    assert errors == [] and sorted(r.name for r in rules) == ["Artemis_Lsass_Minidump_File", "Dl_A", "Dl_B"]


def test_api_download_sigma_zip(tmp_path, mine_api):
    import zipfile
    mine_api.save_sigma(SG, None, "error")
    gen = mine_api.list_rules("sigma", "", {"source": ["generated"]}, "name", 0, 3)["items"]
    mine = mine_api.list_rules("sigma", "", {"source": ["mine"]})["items"]
    out = tmp_path / "rules.zip"
    mine_api._dialog = lambda k, n: str(out)
    res = mine_api.download_rules("sigma", [r["key"] for r in gen + mine])
    assert res == {"saved": str(out)}
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
        assert len(names) == 5 and "LICENSES.txt" in names
        assert "bbbbbbbb-0000-4000-8000-000000000002.yml" in names
        assert z.read("bbbbbbbb-0000-4000-8000-000000000002.yml").decode("utf-8") == SG
        lic = z.read("LICENSES.txt").decode("utf-8")
        assert "MIT" in lic and "DRL 1.1" in lic
        assert all(n.endswith(".yml") and ":" not in n for n in names if n != "LICENSES.txt")


def test_api_download_errors(tmp_path, mine_api):
    assert mine_api.download_rules("sigma", []) .get("error")
    assert "error" in mine_api.download_rules("bogus", ["x"])
    assert "error" in mine_api.download_rules("sigma", ["no-such-key"])
    assert "error" in mine_api.download_rules("sigma", "notalist")
    key = mine_api.list_rules("sigma", "", None, "name", 0, 1)["items"][0]["key"]
    assert mine_api.download_rules("sigma", [key]) == {"cancelled": True}


def test_api_save_yara_multi(mine_api):
    res = mine_api.save_yara_multi('rule Multi_Y { strings: $a = "multi-y" condition: $a }', ["T1059.001", "T1105"])
    assert "error" not in res, res
    assert res["saved"] == ["Multi_Y"] and res["techniques"] == ["T1059.001", "T1105"]
    rows = mine_api.list_rules("yara", "Multi_Y")["items"]
    assert len(rows) == 1 and rows[0]["techniques"] == ["T1059.001", "T1105"]
    meta = mine_api.save_yara_multi('rule Meta_Y { meta: mitre_attack = "T1003.001" strings: $a = "m-y" '
                                    'condition: $a }', None)
    assert meta["techniques"] == ["T1003.001"]
    assert "pick at least one technique" in mine_api.save_yara_multi('rule None_Y { strings: $a = "n" '
                                                                     'condition: $a }', [])["error"]
    assert "error" in mine_api.save_yara_multi("garbage", ["T1059.001"])
    assert "error" in mine_api.save_yara_multi('rule Q { strings: $a = "q" condition: $a }', ["bad id"])


def test_api_save_yara_multi_all_or_nothing(mine_api):
    d = myhunts.data_dir() / "my-yara"
    d.mkdir(parents=True, exist_ok=True)
    (d / "T1105.yar").write_text("rule Broken { condition: ", encoding="utf-8")  # unreadable: refuses to merge
    res = mine_api.save_yara_multi('rule Aon_Y { strings: $a = "aon" condition: $a }', ["T1059.001", "T1105"])
    assert "error" in res
    assert not (d / "T1059.001.yar").exists()
    assert (d / "T1105.yar").read_text(encoding="utf-8") == "rule Broken { condition: "


def test_api_export_import_carry_sigma(tmp_path, mine_api):
    mine_api.save_sigma(SG, ["T1059.001", "T1105"], "error")
    out = tmp_path / "s.yaml"
    mine_api._dialog = lambda k, n: str(out)
    assert mine_api.export_hunts() == {"path": str(out), "count": 0, "sigma_count": 1}
    mine_api.delete_sigma("bbbbbbbb-0000-4000-8000-000000000002")
    res = mine_api.import_hunts("skip")
    assert res["sigma_imported"] == 1 and res["sigma_duplicates"] == []
    got = mine_api.get_sigma("bbbbbbbb-0000-4000-8000-000000000002")["rule"]
    assert got["text"] == SG and got["techniques"] == ["T1059.001", "T1105"]
    again = mine_api.import_hunts("skip")
    assert again["sigma_imported"] == 0 and again["sigma_duplicates"] == ["bbbbbbbb-0000-4000-8000-000000000002"]


def test_api_state_kept_when_rebuild_fails(mine_api, monkeypatch):
    import artemis.app as app_mod
    before = mine_api.list_rules("sigma")["total"]
    store = mine_api._store
    monkeypatch.setattr(app_mod, "build_payload", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("rb")))
    assert mine_api.save_sigma(SG, None, "error") == {"error": "rb"}
    assert mine_api._store is store and mine_api.list_rules("sigma")["total"] == before


# ---------------------------------------------------------------- bulk import (Task 5)

def _run_apply(api, items, choices):
    """bulk_apply runs on a worker thread: start it, poll bulk_progress, return the apply result."""
    import time
    started = api.bulk_apply(items, choices)
    if "error" in started:
        return started
    assert started == {"started": True, "total": len(items)}
    for _ in range(600):
        st = api.bulk_progress()
        if not st["running"]:
            assert st["result"] is not None
            return st["result"]
        time.sleep(0.05)
    raise AssertionError("bulk_apply did not finish")


def _bulk_csv(tmp_path, rows=None):
    p = tmp_path / "h.csv"
    p.write_bytes(("technique_id,platform,title,query\r\n" + "".join(rows or [
        'T1059.001,splunk_spl,Bulk A,"q ""1"""\r\n', "T1059.001,kata_7_1,Bulk A,q2\r\n",
        "T9999,splunk_spl,Bad,q\r\n"])).encode("utf-8"))
    return p


def test_api_bulk_parse_sources_and_cancel(tmp_path, mine_api):
    p = _bulk_csv(tmp_path)
    before = sorted(f.name for f in myhunts.data_dir().rglob("*") if f.is_file())
    mine_api._dialog = lambda k, n: str(p)
    res = mine_api.bulk_parse("csv")
    assert res["error"] is None and len(res["items"]) == 2
    assert res["items"][0]["payload"]["raw_queries"] == {"splunk_spl": 'q "1"', "kata_7_1": "q2"}
    assert [i["status"] for i in res["items"]] == ["ready", "rejected"]
    assert mine_api.bulk_parse("csv", str(p))["items"][0]["title"] == "Bulk A"  # explicit path, no dialog
    paste = mine_api.bulk_parse("paste", "### T1059.001 | splunk_spl | P\nq\n")
    assert paste["items"][0]["status"] == "ready"
    kinds = []
    mine_api._dialog = lambda k, n: kinds.append(k) or None
    for src in ("csv", "xlsx", "folder", "artemis"):
        assert mine_api.bulk_parse(src) == {"cancelled": True}
    assert kinds == ["open", "open", "folder", "open_many"]
    assert sorted(f.name for f in myhunts.data_dir().rglob("*") if f.is_file()) == before  # parse wrote nothing


def test_api_bulk_parse_errors_never_raise(mine_api):
    assert "error" in mine_api.bulk_parse("nope")
    assert "error" in mine_api.bulk_parse("paste", None)
    assert mine_api.bulk_parse("csv", "/no/such/file.csv")["error"]
    assert "error" in Api(dialog=lambda k, n: None).bulk_parse("paste", "### T1059 | sigma\nx")  # no data dir
    boom = Api(dialog=lambda k, n: (_ for _ in ()).throw(RuntimeError("dlg")), data_dir=myhunts.data_dir())
    assert "error" in boom.bulk_parse("folder")


def test_api_bulk_apply_writes_and_returns_payload(tmp_path, mine_api):
    items = mine_api.bulk_parse("csv", str(_bulk_csv(tmp_path)))["items"]
    res = _run_apply(mine_api, items, {})
    assert "error" not in res, res
    assert res["imported"] == {"hunt": 1, "sigma": 0, "yara": 0} and res["rejected"] == 1 and res["skipped"] == 0
    assert "Bulk A" in res["report"] and "unknown technique id 'T9999'" in res["report"]
    assert res["payload"]["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1
    again = mine_api.bulk_parse("csv", str(_bulk_csv(tmp_path)))["items"]
    assert again[0]["status"] == "duplicate" and again[0]["choices"] == ["skip", "replace", "keep_both"]
    res = _run_apply(mine_api, again, {again[0]["key"]: "keep_both"})
    assert res["imported"]["hunt"] == 1
    titles = {c["title"] for c in mine_api.get_cards("splunk_spl", "T1059.001") if c["source"] == "mine"}
    assert titles == {"Bulk A", "Bulk A (2)"}


def test_api_bulk_apply_bad_input_never_raises(mine_api):
    assert "error" in mine_api.bulk_apply("x", {})
    assert "error" in mine_api.bulk_apply([], "x")
    assert "error" in Api(dialog=lambda k, n: None).bulk_apply([], {})
    res = _run_apply(mine_api, [{"kind": "hunt"}], {})
    assert res["errors"] and "payload" in res


def test_api_save_template(tmp_path, mine_api):
    for fmt in ("csv", "xlsx"):
        out = tmp_path / f"artemis-hunts-template.{fmt}"
        names = []
        mine_api._dialog = lambda k, n: names.append((k, n)) or str(out)
        assert mine_api.save_template(fmt) == {"path": str(out)}
        assert names == [("save", f"artemis-hunts-template.{fmt}")]
        res = mine_api.bulk_parse(fmt, str(out))
        assert res["error"] is None and len(res["items"]) == 1 and res["items"][0]["status"] == "ready"
    mine_api._dialog = lambda k, n: None
    assert mine_api.save_template("csv") == {"cancelled": True}
    assert "error" in mine_api.save_template("pdf")


def test_api_bulk_artemis_files_multi_dialog(tmp_path, mine_api):
    mine_api.save_hunt(_build())
    out = tmp_path / "x.artemis-hunts.yaml"
    mine_api._dialog = lambda k, n: str(out)
    mine_api.export_hunts()
    mine_api._dialog = lambda k, n: (str(out), str(out))
    res = mine_api.bulk_parse("artemis")
    assert res["error"] is None and [i["status"] for i in res["items"]] == ["duplicate", "duplicate"]


# ---------------------------------------------------------------- Task 4 fix round 1

def test_download_yara_private_helper_clash_left_out(tmp_path, mine_api):
    from artemis.yara import parse_yara
    a = 'private rule Helper { strings: $a = "helper-one" condition: $a }\nrule Dep_A { condition: Helper }'
    b = 'private rule Helper { strings: $a = "helper-two" condition: $a }\nrule Dep_B { condition: Helper }'
    assert "error" not in mine_api.save_yara("T1059.001", a)
    assert "error" not in mine_api.save_yara("T1105", b)
    keys = [r["key"] for r in mine_api.list_rules("yara", "Dep_")["items"]]
    assert len(keys) == 2
    out = tmp_path / "h.yar"
    mine_api._dialog = lambda k, n: str(out)
    assert mine_api.download_rules("yara", keys) == {"saved": str(out)}
    text = out.read_text(encoding="utf-8")
    rules, errors = parse_yara(text, "mine")
    assert errors == [] and sorted(r.name for r in rules) == ["Dep_A", "Helper"]
    assert "helper-one" in text and "helper-two" not in text
    assert "// Left out: Dep_B" in text and "Helper" in text.split("// Left out: Dep_B")[1].splitlines()[0]
    # M8: the header counts the selected rules, helpers separately
    assert "1 YARA rule(s)" in text.splitlines()[0] and "1 helper" in text.splitlines()[0]
    assert "// Helper rules" in text


def test_download_yara_header_counts_selected_not_helpers(tmp_path, mine_api):
    a = 'private rule Hlp { strings: $a = "hlp" condition: $a }\nrule Use_A { condition: Hlp }\n' \
        'rule Use_B { condition: Hlp }'
    assert "error" not in mine_api.save_yara("T1059.001", a)
    keys = [r["key"] for r in mine_api.list_rules("yara", "Use_")["items"]]
    out = tmp_path / "c.yar"
    mine_api._dialog = lambda k, n: str(out)
    mine_api.download_rules("yara", keys)
    first = out.read_text(encoding="utf-8").splitlines()[0]
    assert "2 YARA rule(s)" in first and "1 helper" in first


def test_sigma_zip_avoids_windows_reserved_names():
    import io
    import zipfile
    from artemis.app import _sigma_zip
    rules = [{"rule_id": rid, "title": "t", "text": "title: t\n", "source": "mine"}
             for rid in ("con", "NUL.txt", "com1", "lpt9", "aux")]
    rules.append({"rule_id": "", "title": "prn", "text": "title: prn\n", "source": "mine"})
    names = zipfile.ZipFile(io.BytesIO(_sigma_zip(rules))).namelist()
    reserved = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
    assert len(names) == 7
    assert all(n.split(".")[0].lower() not in reserved for n in names)


def test_preview_sigma_skip_reason_never_empty(mine_api, monkeypatch):
    import artemis.app as app_mod

    class Boom(Exception):
        def __str__(self):
            return ""
    monkeypatch.setattr(app_mod, "convert_text", lambda *a, **k: (_ for _ in ()).throw(Boom()))
    res = mine_api.preview_sigma(SG, None, "splunk_spl")
    assert res["unavailable_reason"] == "no query conversion: Boom"


def _catalog_content(tmp_path):
    """A copy of content/ with a real attack_catalog.json (the repo ships without one)."""
    import json
    import shutil
    from artemis.bundle import build_payload as bp
    root = Path(__file__).resolve().parent.parent
    dst = tmp_path / "content"
    shutil.copytree(root / "content", dst)
    ids = {t["id"]: t for t in bp(root / "content")[0]["techniques"]}
    for tid, name in (("T1059", "Command and Scripting Interpreter"), ("T1105", "Ingress Tool Transfer")):
        ids.setdefault(tid, {"id": tid, "name": name, "tactics": ["Execution"], "platforms": ["Windows"],
                             "is_subtechnique": False, "parent_id": None})
    (dst / "attack_catalog.json").write_text(json.dumps({"source": "mitre-attack-test",
                                                         "techniques": list(ids.values())}), encoding="utf-8")
    return dst


def test_mine_sigma_resolved_against_catalog_with_warnings(tmp_path, mine_api, monkeypatch):
    import artemis.app as app_mod
    content = _catalog_content(tmp_path)
    real = app_mod.resource_path
    monkeypatch.setattr(app_mod, "resource_path", lambda rel: content if rel == "content" else real(rel))
    text = SG.replace("    - attack.t1059.001\n", "    - attack.t1086\n    - attack.t1059.999\n")
    pv = mine_api.preview_sigma(text, None, "splunk_spl")
    assert any("T1086" in w for w in pv["warnings"]) and any("T1059.999" in w and "T1059" in w
                                                             for w in pv["warnings"])
    res = mine_api.save_sigma(text, None, "error")
    assert "error" not in res, res
    assert any("T1086" in w for w in res["warnings"]) and any("filed under T1059" in w for w in res["warnings"])
    ids = {t["id"] for t in res["payload"]["techniques"]}
    assert "T1086" not in ids and "T1059.999" not in ids
    assert res["payload"]["sigma_coverage"].get("T1059") == 1 and "T1086" not in res["payload"]["sigma_coverage"]
    assert any(c["source"] == "mine" for c in mine_api.get_cards("splunk_spl", "T1059"))
    row = mine_api.list_rules("sigma", "Api Sigma Rule")["items"][0]
    assert row["resolved_techniques"] == ["T1059"] and row["techniques"] == ["T1086", "T1059.999"]
    # nothing resolves: the rule is still reachable under the id given
    lone = SG.replace("bbbbbbbb-0000-4000-8000-000000000002", "bbbbbbbb-0000-4000-8000-000000000009") \
             .replace("attack.t1059.001", "attack.t1086")
    res2 = mine_api.save_sigma(lone, None, "error")
    assert "T1086" in {t["id"] for t in res2["payload"]["techniques"]}
    assert any("T1086" in w and "as given" in w for w in res2["warnings"])
    clean = mine_api.preview_sigma(SG, None, "splunk_spl")
    assert clean["warnings"] == []


def test_preview_and_save_warnings_empty_without_catalog(mine_api):
    assert mine_api.preview_sigma(SG, None, "splunk_spl")["warnings"] == []
    assert mine_api.preview_sigma("title: [x\n", None, "splunk_spl")["warnings"] == []
    assert mine_api.save_sigma(SG, None, "error")["warnings"] == []


def test_api_bulk_apply_progress_and_single_run(tmp_path, mine_api, monkeypatch):
    import threading
    from artemis import bulk
    idle = mine_api.bulk_progress()
    assert idle == {"running": False, "done": 0, "total": 0, "current": "", "result": None}
    items = mine_api.bulk_parse("paste", "".join(f"### T1059.001 | splunk_spl | S{i}\nq\n" for i in range(3)))["items"]
    gate, reached = threading.Event(), threading.Event()
    real = bulk.save_hunt

    def slow(d, h, **kw):
        if h["title"] == "S1":
            reached.set()
            gate.wait(10)
        return real(d, h, **kw)
    monkeypatch.setattr(bulk, "save_hunt", slow)
    assert mine_api.bulk_apply(items, {}) == {"started": True, "total": 3}
    assert reached.wait(10)
    st = mine_api.bulk_progress()
    assert st["running"] and st["done"] == 1 and st["total"] == 3 and st["current"] == "S0" and st["result"] is None
    assert mine_api.bulk_apply(items, {}) == {"error": "an import is already running"}
    gate.set()
    for _ in range(200):
        st = mine_api.bulk_progress()
        if not st["running"]:
            break
        import time
        time.sleep(0.05)
    assert st["done"] == 3 and st["result"]["imported"]["hunt"] == 3 and "payload" in st["result"]
    assert mine_api.bulk_apply(items, {})["started"] is True  # a new run is allowed once finished
    _wait = _run_apply  # noqa: F841


IMPORT_BUSY = {"error": "an import is running — wait for it to finish"}


def test_api_mutations_refused_while_bulk_import_runs(mine_api):
    """Defence in depth beside the UI lock: no save/delete races the bulk worker's writes."""
    api = mine_api
    yara = 'rule Busy_Rule\n{\n    strings:\n        $a = "x"\n    condition:\n        $a\n}\n'
    sigma = ("title: Busy\nid: 55555555-0000-4000-8000-000000000005\nlogsource:\n  category: process_creation\n"
             "  product: windows\ndetection:\n  sel:\n    Image|endswith: x.exe\n  condition: sel\n")
    hunt = {"mode": "raw", "technique_id": "T1059.001", "title": "Busy", "raw_queries": {"splunk_spl": "q"}}
    calls = {
        "save_hunt": lambda: api.save_hunt(hunt),
        "delete_hunt": lambda: api.delete_hunt("whatever"),
        "save_yara": lambda: api.save_yara("T1059.001", yara),
        "delete_yara": lambda: api.delete_yara("T1059.001", "Busy_Rule"),
        "save_yara_multi": lambda: api.save_yara_multi(yara, ["T1059.001"]),
        "replace_yara": lambda: api.replace_yara("Busy_Rule", ["T1059.001"], yara, ["T1059.001"]),
        "delete_yara_everywhere": lambda: api.delete_yara_everywhere("Busy_Rule", ["T1059.001"]),
        "save_sigma": lambda: api.save_sigma(sigma, ["T1059.001"]),
        "delete_sigma": lambda: api.delete_sigma("55555555-0000-4000-8000-000000000005"),
        "import_hunts": lambda: api.import_hunts("skip"),
        "import_sigma": lambda: api.import_sigma(),
    }
    before = sorted((str(f), f.read_bytes()) for f in api._data_dir.rglob("*") if f.is_file())
    api._bulk_state = {"running": True, "done": 0, "total": 1, "current": "", "result": None}
    for name, call in calls.items():
        assert call() == IMPORT_BUSY, name
    after = sorted((str(f), f.read_bytes()) for f in api._data_dir.rglob("*") if f.is_file())
    assert after == before
    api._bulk_state["running"] = False
    assert "payload" in api.save_hunt(hunt)          # allowed again once the worker is done


def test_api_bulk_apply_worker_crash_is_reported(mine_api, monkeypatch):
    from artemis import bulk
    monkeypatch.setattr(bulk, "apply", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    res = _run_apply(mine_api, [], {})
    assert res == {"error": "boom"}


# ---------- Task 6: window geometry and settings ----------

from types import SimpleNamespace as _NS

from artemis.app import WindowKeeper, initial_geometry, load_settings, save_settings


def _screen(w, h, x=0, y=0, frame=None):
    return _NS(x=x, y=y, width=w, height=h, frame=frame)


def test_initial_geometry_no_screens_falls_back():
    g = initial_geometry([], None)
    assert g == {"x": None, "y": None, "width": 1280, "height": 800, "maximized": False}
    assert initial_geometry(None, None)["width"] == 1280


def test_initial_geometry_small_screen_keeps_minimum_and_centres():
    g = initial_geometry([_screen(1366, 768)], None)
    # 90 % of 1366x768 is 1229x691: above the 1024x640 minimum.
    assert (g["width"], g["height"]) == (1229, 691)
    assert (g["x"], g["y"]) == ((1366 - 1229) // 2, (768 - 691) // 2)
    assert g["maximized"] is False
    # A 1093x614 logical screen (1366x768 at 125 %): minimum width, never larger than the screen.
    g = initial_geometry([_screen(1093, 614)], None)
    assert (g["width"], g["height"]) == (1024, 614)
    assert g["x"] == (1093 - 1024) // 2 and g["y"] == 0


def test_initial_geometry_4k_and_work_area():
    g = initial_geometry([_screen(3840, 2160)], None)
    assert (g["width"], g["height"]) == (3456, 1944)
    assert (g["x"], g["y"]) == (192, 108)
    # The work area (frame, WinForms-style capitalised attributes) wins over the full bounds.
    frame = _NS(X=0, Y=0, Width=1920, Height=1040)
    g = initial_geometry([_screen(1920, 1080, frame=frame)], None)
    assert (g["width"], g["height"]) == (1728, 936)
    assert g["y"] == (1040 - 936) // 2


def test_initial_geometry_restores_saved_on_screen():
    saved = {"x": 100, "y": 80, "width": 1500, "height": 900, "maximized": False}
    assert initial_geometry([_screen(1920, 1080)], saved) == saved
    # A second monitor to the right holds it.
    on_second = {"x": 2200, "y": 100, "width": 1400, "height": 900, "maximized": False}
    assert initial_geometry([_screen(1920, 1080), _screen(2560, 1440, x=1920)], on_second) == on_second


def test_initial_geometry_ignores_saved_off_screen_or_bad():
    screens = [_screen(1920, 1080)]
    default = initial_geometry(screens, None)
    for bad in ({"x": 2500, "y": 100, "width": 1400, "height": 900, "maximized": False},   # monitor unplugged
                {"x": 100, "y": -900, "width": 1400, "height": 900, "maximized": False},   # title bar off the top
                {"x": "a", "y": 0, "width": 1400, "height": 900},
                {"width": 0, "height": 900, "x": 0, "y": 0},
                ["not", "a", "dict"], "junk"):
        assert initial_geometry(screens, bad) == default, bad


def test_initial_geometry_saved_maximised_kept_and_clamped():
    saved = {"x": 10, "y": 10, "width": 5000, "height": 3000, "maximized": True}
    g = initial_geometry([_screen(1920, 1080)], saved)
    assert g["maximized"] is True
    assert g["width"] <= 1920 and g["height"] <= 1080
    # Saved smaller than the minimum grows to it.
    g = initial_geometry([_screen(1920, 1080)], {"x": 10, "y": 10, "width": 300, "height": 200, "maximized": False})
    assert (g["width"], g["height"]) == (1024, 640)


def test_initial_geometry_tolerates_odd_screen_objects():
    class Broken:
        @property
        def width(self):
            raise RuntimeError("no gui")
    assert initial_geometry([Broken()], None)["width"] == 1280
    assert initial_geometry([_NS()], None)["width"] == 1280


class _FakeWindow:
    # Like pywebview 5.x/6.x: `maximized` is the create_window argument and never changes.
    def __init__(self):
        self.x, self.y, self.width, self.height, self.maximized = 50, 60, 1400, 900, False


def test_window_keeper_saves_normal_geometry_and_maximised_flag(tmp_path):
    w = _FakeWindow()
    k = WindowKeeper(tmp_path, delay=None)
    k.attach(w)
    k.changed()
    k.flush()
    assert json.loads((tmp_path / "window.json").read_text(encoding="utf-8")) == \
        {"x": 50, "y": 60, "width": 1400, "height": 900, "maximized": False}
    # Maximising (tracked from the event, the attribute stays False) keeps the last normal size and position.
    k.on_maximized()
    w.x, w.y, w.width, w.height = -8, -8, 1936, 1056
    k.changed()
    k.flush()
    got = json.loads((tmp_path / "window.json").read_text(encoding="utf-8"))
    assert got == {"x": 50, "y": 60, "width": 1400, "height": 900, "maximized": True}
    assert not list(tmp_path.glob(".*.tmp"))


def test_window_keeper_never_raises(tmp_path):
    class Gone:
        @property
        def x(self):
            raise RuntimeError("closed")
    k = WindowKeeper(tmp_path / "f.txt" / "nested", delay=None)
    k.attach(Gone())
    k.changed()
    k.flush()          # unwritable dir and unreadable window: silently skipped
    assert WindowKeeper.load(tmp_path / "missing") is None
    (tmp_path / "window.json").write_text("{broken", encoding="utf-8")
    assert WindowKeeper.load(tmp_path) is None


def test_window_keeper_debounces(tmp_path):
    import time
    w = _FakeWindow()
    k = WindowKeeper(tmp_path, delay=0.05)
    k.attach(w)
    for i in range(5):
        w.width = 1400 + i
        k.changed()
    assert not (tmp_path / "window.json").exists()
    time.sleep(0.3)
    assert json.loads((tmp_path / "window.json").read_text(encoding="utf-8"))["width"] == 1404


def test_settings_round_trip(tmp_path):
    assert load_settings(tmp_path) == {}
    api = Api(dialog=lambda k, n: None, data_dir=tmp_path)
    assert api.save_setting("zoom", 1.2) == {"ok": True}
    assert load_settings(tmp_path) == {"zoom": 1.2}
    assert api.save_setting("zoom", 0.8) == {"ok": True}
    assert load_settings(tmp_path)["zoom"] == 0.8
    save_settings(tmp_path, {"zoom": 1.1, "other": "kept"})
    assert api.save_setting("zoom", 1.0) == {"ok": True}
    assert load_settings(tmp_path) == {"zoom": 1.0}        # only known, valid settings reach the page
    assert json.loads((tmp_path / "settings.json").read_text(encoding="utf-8")) == {"zoom": 1.0, "other": "kept"}


def test_save_setting_rejects_bad_input(tmp_path):
    api = Api(dialog=lambda k, n: None, data_dir=tmp_path)
    for key, value in (("zoom", 2.0), ("zoom", 0.5), ("zoom", "1.2"), ("zoom", True), ("zoom", float("nan")),
                       ("theme", "pink"), ("theme", 1), ("colour", "light"), (None, 1)):
        res = api.save_setting(key, value)
        assert "error" in res, (key, value)
    assert load_settings(tmp_path) == {}
    assert "error" in Api(dialog=lambda k, n: None).save_setting("zoom", 1.0)   # no data dir


def test_theme_setting_round_trip(tmp_path):
    api = Api(dialog=lambda k, n: None, data_dir=tmp_path)
    for theme in ("light", "terminal", "navy", "contrast", "dark"):
        assert api.save_setting("theme", theme) == {"ok": True}
        assert load_settings(tmp_path)["theme"] == theme


def test_view_setting_round_trip_and_rejects_bad_values(tmp_path):
    api = Api(dialog=lambda k, n: None, data_dir=tmp_path)
    for v in ("sigma", "yara", "platform"):
        assert api.save_setting("view", v) == {"ok": True}
        assert load_settings(tmp_path)["view"] == v
    assert api.save_setting("zoom", 1.1) == {"ok": True}
    assert load_settings(tmp_path) == {"view": "platform", "zoom": 1.1}
    for bad in ("Sigma", "rules", "", None, 1, ["sigma"], {"v": "sigma"}):
        assert "error" in api.save_setting("view", bad), bad
    assert load_settings(tmp_path) == {"view": "platform", "zoom": 1.1}
    save_settings(tmp_path, {"view": "techniques"})
    assert load_settings(tmp_path) == {}                    # an unknown view never reaches the page


def test_load_settings_ignores_corrupt_or_invalid(tmp_path):
    (tmp_path / "settings.json").write_text("not json", encoding="utf-8")
    assert load_settings(tmp_path) == {}
    (tmp_path / "settings.json").write_text('{"zoom": 9}', encoding="utf-8")
    assert load_settings(tmp_path) == {}
    (tmp_path / "settings.json").write_text('[1, 2]', encoding="utf-8")
    assert load_settings(tmp_path) == {}


def test_run_desktop_sizes_window_from_screen_and_saves(tmp_path, monkeypatch):
    import types
    from artemis import app as app_mod
    calls = {}

    class Ev:
        def __init__(self):
            self.items = []

        def __iadd__(self, fn):
            self.items.append(fn)
            return self

    class Win:
        def __init__(self):
            self.events = types.SimpleNamespace(**{n: Ev() for n in
                                                   ("loaded", "closing", "resized", "moved", "maximized", "restored")})
            self.x, self.y, self.width, self.height, self.maximized = 30, 40, 1500, 950, False

        def evaluate_js(self, js):
            pass

    win = Win()

    def create_window(title, **kw):
        calls.update(kw)
        return win

    def start():
        for fn in win.events.resized.items:
            fn()
        for fn in win.events.closing.items:
            fn()

    fake = types.SimpleNamespace(screens=[_screen(1920, 1080)], create_window=create_window, start=start)
    monkeypatch.setitem(sys.modules, "webview", fake)
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path))
    save_settings(tmp_path, {"zoom": 1.3})
    assert app_mod.run_desktop() == 0
    assert (calls["width"], calls["height"], calls["x"], calls["y"]) == (1728, 972, 96, 54)
    assert calls["min_size"] == (1024, 640) and calls["maximized"] is False
    from urllib.parse import urlparse
    from urllib.request import url2pathname
    html = Path(url2pathname(urlparse(calls["url"]).path)).read_text(encoding="utf-8")
    assert '"settings": {"zoom": 1.3}' in html
    assert json.loads((tmp_path / "window.json").read_text(encoding="utf-8")) == \
        {"x": 30, "y": 40, "width": 1500, "height": 950, "maximized": False}


def test_window_keeper_reads_after_maximise_settles(tmp_path):
    import time
    w = _FakeWindow()
    k = WindowKeeper(tmp_path, delay=0.05)
    k.attach(w)
    k.changed(); time.sleep(0.2)                     # normal geometry saved
    # Maximising: `resized` arrives first, the maximized flag a moment later.
    w.x, w.y, w.width, w.height = -8, -8, 1936, 1056
    k.changed()
    k.on_maximized()
    k.changed(); time.sleep(0.2)
    assert json.loads((tmp_path / "window.json").read_text(encoding="utf-8")) == \
        {"x": 50, "y": 60, "width": 1400, "height": 900, "maximized": True}
    # A resize just before closing is still saved.
    k.on_restored()
    w.x, w.y, w.width, w.height = 10, 20, 1300, 800
    k.changed(); k.close()
    assert json.loads((tmp_path / "window.json").read_text(encoding="utf-8"))["width"] == 1300


# ---------- Task 6 fix round 1: released pywebview 5.x/6.x units, events, edges ----------

from artemis.app import window_units


def test_initial_geometry_top_edge_tolerance_and_x_clamp():
    screens = [_screen(1920, 1080)]
    # A few px above the top edge (Windows' invisible resize border) still restores.
    g = initial_geometry(screens, {"x": 100, "y": -7, "width": 1400, "height": 900, "maximized": False})
    assert (g["x"], g["y"]) == (100, -7)
    # Width clamped to the screen: x comes back onto it.
    g = initial_geometry(screens, {"x": 900, "y": 10, "width": 2600, "height": 900, "maximized": False})
    assert (g["x"], g["width"]) == (0, 1920)


def test_initial_geometry_size_only_when_position_unknown():
    g = initial_geometry([_screen(1920, 1080)], {"x": None, "y": None, "width": 1500, "height": 900,
                                                 "maximized": True})
    assert (g["width"], g["height"], g["maximized"]) == (1500, 900, True)
    assert (g["x"], g["y"]) == ((1920 - 1500) // 2, (1080 - 900) // 2)


def test_initial_geometry_physical_screens_scaled_to_logical():
    # pywebview 5.x/6.x on a DPI-aware process: 2560x1440 physical at 200 % is 1280x720 logical.
    g = initial_geometry([_screen(2560, 1440)], None, screen_scale=2.0)
    assert (g["width"], g["height"]) == (1152, 648)
    assert (g["x"], g["y"]) == (64, 36)


def test_window_units_models():
    head = [_NS(x=0, y=0, width=1536, height=864, frame=None, scale=1.25)]
    assert window_units(head, "win32", (1.25, True)) == {"screen": 1.0, "size": 1.0, "pos": 1.0, "legacy": False}
    legacy = [_screen(1920, 1080)]
    assert window_units(legacy, "win32", (1.25, True)) == {"screen": 1.25, "size": 1.25, "pos": 1.25, "legacy": True}
    assert window_units(legacy, "win32", (1.25, False))["screen"] == 1.0          # not DPI-aware yet: logical bounds
    assert window_units(legacy, "win32", (None, False)) == {"screen": 1.0, "size": 1.0, "pos": None, "legacy": True}
    assert window_units(legacy, "linux", (None, False)) == {"screen": 1.0, "size": 1.0, "pos": 1.0, "legacy": False}


def test_window_keeper_ignores_minimised_and_unknown_position(tmp_path):
    w = _FakeWindow()
    k = WindowKeeper(tmp_path, delay=None)
    k.attach(w)
    k.changed()
    k.on_minimized()
    w.x, w.y = -32000, -32000
    k.changed()
    k.flush()
    assert json.loads((tmp_path / "window.json").read_text(encoding="utf-8"))["x"] == 50
    k2 = WindowKeeper(tmp_path / "b", delay=None, units={"screen": 1.0, "size": 1.0, "pos": None, "legacy": True})
    k2.attach(w)
    w.x, w.y = 50, 60
    k2.changed(); k2.flush()
    got = json.loads((tmp_path / "b" / "window.json").read_text(encoding="utf-8"))
    assert got == {"x": None, "y": None, "width": 1400, "height": 900, "maximized": False}


def _legacy_webview(scale, screens_phys, calls, script):
    """A webview module shaped like released pywebview 5.x/6.x on Windows: physical screen bounds (the
    process is DPI-aware), create_window position multiplied by the scale but size used as is,
    physical getters, and a `maximized` attribute that never changes after create_window."""
    import types

    class Ev:
        def __init__(self):
            self.items = []

        def __iadd__(self, fn):
            self.items.append(fn)
            return self

        def fire(self):
            for fn in self.items:
                fn()

    class Win:
        def __init__(self, kw):
            self.events = types.SimpleNamespace(**{n: Ev() for n in ("loaded", "closing", "resized", "moved",
                                                                       "maximized", "restored", "minimized")})
            self.maximized = kw.get("maximized", False)
            self.width, self.height = kw["width"], kw["height"]
            self.x = int(kw["x"] * scale) if kw.get("x") is not None else 0
            self.y = int(kw["y"] * scale) if kw.get("y") is not None else 0
            self.native = types.SimpleNamespace(scale_factor=scale)

        def evaluate_js(self, js):
            pass

    holder = {}

    def create_window(title, **kw):
        calls.append(kw)
        holder["w"] = Win(kw)
        return holder["w"]

    def start():
        script(holder["w"])

    return types.SimpleNamespace(screens=[_screen(*screens_phys)], create_window=create_window, start=start)


def _cycle(app_mod, monkeypatch, scale, calls, script=lambda w: w.events.closing.fire()):
    fake = _legacy_webview(scale, (int(1920 * scale), int(1080 * scale)), calls, script)
    monkeypatch.setitem(sys.modules, "webview", fake)
    monkeypatch.setattr(app_mod, "_detect_dpi", lambda: (scale, True))
    monkeypatch.setattr(app_mod.sys, "platform", "win32")
    assert app_mod.run_desktop() == 0


@pytest.mark.parametrize("scale", [1.25, 2.0])
def test_legacy_pywebview_restore_has_no_drift(tmp_path, monkeypatch, scale):
    from artemis import app as app_mod
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path))
    calls = []
    _cycle(app_mod, monkeypatch, scale, calls)        # first run: 90 % of 1920x1080 logical, centred
    for _ in range(3):
        _cycle(app_mod, monkeypatch, scale, calls)
    first = calls[0]
    assert (first["x"], first["y"]) == (96, 54)                       # logical: pywebview multiplies by the scale
    assert (first["width"], first["height"]) == (round(1728 * scale), round(972 * scale))   # physical size
    assert all((c["x"], c["y"], c["width"], c["height"]) == (first["x"], first["y"], first["width"], first["height"])
               for c in calls), calls
    assert json.loads((tmp_path / "window.json").read_text(encoding="utf-8")) == \
        {"x": 96, "y": 54, "width": 1728, "height": 972, "maximized": False}


def test_legacy_pywebview_maximise_then_restore_tracked(tmp_path, monkeypatch):
    from artemis import app as app_mod
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path))
    calls = []

    def maximise(w):
        w.events.maximized.fire()
        w.x, w.y, w.width, w.height = -10, -10, 2420, 1300            # physical maximised bounds
        w.events.resized.fire()
        w.events.closing.fire()

    _cycle(app_mod, monkeypatch, 1.25, calls, maximise)
    got = json.loads((tmp_path / "window.json").read_text(encoding="utf-8"))
    assert got == {"x": 96, "y": 54, "width": 1728, "height": 972, "maximized": True}

    def restore(w):
        assert w.maximized is True                                    # passed to create_window
        w.events.restored.fire()
        w.x, w.y, w.width, w.height = 250, 125, 1500, 1000            # physical normal bounds
        w.events.resized.fire()
        w.events.closing.fire()

    _cycle(app_mod, monkeypatch, 1.25, calls, restore)
    assert calls[-1]["maximized"] is True
    got = json.loads((tmp_path / "window.json").read_text(encoding="utf-8"))
    assert got == {"x": 200, "y": 100, "width": 1200, "height": 800, "maximized": False}


# ---------------------------------------------------------------- Task 7: Sigma section in the technique detail

def test_api_get_technique_sigma_lists_rules_for_the_section(mine_api):
    saved = mine_api.save_sigma(SG.replace("\n", "\r\n"), ["T1059.001"], "error")
    assert "error" not in saved, saved
    rules = mine_api.get_technique_sigma("T1059.001")
    assert isinstance(rules, list) and rules
    assert rules[0]["source"] == "mine" and rules[0]["rule_id"] == saved["saved"]
    assert rules[0]["text"] == SG.replace("\n", "\r\n")      # byte-exact, CRLF kept
    assert {"generated"} <= {r["source"] for r in rules}
    assert all(len(r["conversion"]) == 17 for r in rules)
    assert mine_api.get_technique_sigma("T9999") == []
    assert "error" in Api(dialog=lambda k, n: None).get_technique_sigma(None)


def test_save_text_writes_bytes_exactly(tmp_path):
    out = tmp_path / "rule.yml"
    text = "title: x\r\nlogsource:\n  product: windows\r\n# trailing  \n"
    res = Api(dialog=lambda k, n: str(out)).save_text("rule.yml", text)
    assert res == {"path": str(out)}
    assert out.read_bytes() == text.encode("utf-8")


# ---------------------------------------------------------------- Task 8 fix round 1

def _yrule(name, s, helper=None):
    cond = f"{helper} and $a" if helper else "$a"
    return f'rule {name}\n{{\n    strings:\n        $a = "{s}"\n    condition:\n        {cond}\n}}\n'


def test_api_download_rules_skips_missing_keys(tmp_path, mine_api):
    assert "error" not in mine_api.save_yara_multi(_yrule("Skip_A", "skip-a"), ["T1059.001"])
    key = mine_api.list_rules("yara", "Skip_A")["items"][0]["key"]
    out = tmp_path / "r.yar"
    mine_api._dialog = lambda k, n: str(out)
    res = mine_api.download_rules("yara", [key, "mine:gone"])
    assert res == {"saved": str(out), "missing": ["mine:gone"]}
    assert "Skip_A" in out.read_text(encoding="utf-8")
    assert "error" in mine_api.download_rules("yara", ["mine:gone"])          # nothing left to save


def test_api_rules_exist(mine_api):
    assert "error" not in mine_api.save_yara_multi(_yrule("Exist_A", "ex-a"), ["T1059.001"])
    key = mine_api.list_rules("yara", "Exist_A")["items"][0]["key"]
    assert mine_api.rules_exist("yara", [key, "mine:nope"]) == {"existing": [key]}
    assert "error" in mine_api.rules_exist("bogus", [key])
    assert "error" in mine_api.rules_exist("yara", "notalist")


def test_api_replace_yara_rename_and_move(mine_api):
    assert "error" not in mine_api.save_yara_multi(_yrule("Rep_A", "rep-a"), ["T1059.001", "T1105"])
    res = mine_api.replace_yara("Rep_A", ["T1059.001", "T1105"], _yrule("Rep_B", "rep-b"), ["T1059.001"])
    assert "error" not in res, res
    assert res["saved"] == ["Rep_B"] and res["techniques"] == ["T1059.001"] and "payload" in res
    names = lambda t: [r["name"] for r in mine_api.get_yara(t) if r["source"] == "mine"]
    assert names("T1059.001") == ["Rep_B"] and names("T1105") == []
    # Same name, fewer techniques: replaced in place and removed from the dropped one.
    assert "error" not in mine_api.save_yara_multi(_yrule("Rep_C", "c1"), ["T1059.001", "T1105"])
    assert "error" not in mine_api.replace_yara("Rep_C", ["T1059.001", "T1105"], _yrule("Rep_C", "c2"), ["T1105"])
    assert "Rep_C" not in names("T1059.001")
    assert "c2" in next(r["text"] for r in mine_api.get_yara("T1105") if r["name"] == "Rep_C")


def test_api_replace_yara_rolls_back_a_refused_delete(mine_api):
    d = myhunts.data_dir() / "my-yara"
    helper = "private rule Rb_Helper\n{\n    condition:\n        filesize < 1MB\n}\n"
    assert "error" not in mine_api.save_yara("T1105", helper + _yrule("Rb_User", "u", helper="Rb_Helper"))
    before = {p.name: p.read_bytes() for p in d.glob("*.yar")}
    # Renaming the helper must delete Rb_Helper from T1105, which Rb_User still uses: refused, all restored.
    res = mine_api.replace_yara("Rb_Helper", ["T1105"], "private rule Rb_Helper2\n{\n    condition:\n        true\n}\n",
                                ["T1059.001", "T1105"])
    assert "error" in res and "used by Rb_User" in res["error"]
    assert "payload" in res                                   # the UI still refreshes
    assert {p.name: p.read_bytes() for p in d.glob("*.yar")} == before


def test_api_delete_yara_everywhere(mine_api):
    d = myhunts.data_dir() / "my-yara"
    assert "error" not in mine_api.save_yara_multi(_yrule("Del_A", "del-a"), ["T1059.001", "T1105"])
    res = mine_api.delete_yara_everywhere("Del_A", ["T1059.001", "T1105"])
    assert "error" not in res and res["removed"] == ["T1059.001", "T1105"] and "payload" in res
    assert not mine_api.list_rules("yara", "Del_A")["total"]
    # One technique refuses (the rule is used there): nothing is deleted anywhere.
    helper = "private rule Del_H\n{\n    condition:\n        true\n}\n"
    assert "error" not in mine_api.save_yara("T1059.001", helper)
    assert "error" not in mine_api.save_yara("T1105", helper + _yrule("Del_U", "u", helper="Del_H"))
    before = {p.name: p.read_bytes() for p in d.glob("*.yar")}
    res = mine_api.delete_yara_everywhere("Del_H", ["T1059.001", "T1105"])
    assert "error" in res and "payload" in res
    assert {p.name: p.read_bytes() for p in d.glob("*.yar")} == before
    assert "error" in mine_api.delete_yara_everywhere("No_Such", ["T1059.001"])


def test_api_store_is_frozen_out_of_gc(mine_api):
    """A full GC pass over a 5,000-rule store took 120-280 ms and landed inside Rules-view keystrokes; the
    long-lived store is moved out of the collector's view after each build (gc.freeze)."""
    import gc
    gc.unfreeze()
    mine_api._rebuild()
    assert gc.get_freeze_count() > 0
    store = mine_api._store
    Api(dialog=None, store=store, data_dir=None)
    assert gc.get_freeze_count() > 0


def test_api_replace_yara_returns_the_edited_rules_key(mine_api):
    """Round 2 N-1: two mine rules may share a name under different techniques; the edit reports the key of
    the rule it wrote (name + chosen techniques), never the other one."""
    rows = lambda: [r for r in mine_api.list_rules("yara", "Dup", {"source": ["mine"]}, "name", 0, 50)["items"]
                    if r["name"] == "Dup"]
    assert "error" not in mine_api.save_yara_multi(_yrule("Dup", "zzz-other"), ["T1003"])
    res = mine_api.save_yara_multi(_yrule("Dup", "orig"), ["T1059"])
    assert res["keys"] == {"Dup": next(r["key"] for r in rows() if r["techniques"] == ["T1059"])}
    for edit in ("aaa", "mmm", "zzz", "edited-1", "edited-2"):
        res = mine_api.replace_yara("Dup", ["T1059"], _yrule("Dup", edit), ["T1059"])
        assert "error" not in res, res
        mine = {r["key"]: r["techniques"] for r in rows()}
        assert mine[res["keys"]["Dup"]] == ["T1059"], (edit, res["keys"], mine)


def test_api_replace_yara_reports_a_clash_with_a_rule_already_under_the_target(mine_api):
    assert "error" not in mine_api.save_yara_multi(_yrule("Clash_A", "a"), ["T1059.001"])
    assert "error" not in mine_api.save_yara_multi(_yrule("Clash_B", "b"), ["T1105"])
    # Clash_A (under T1059.001 only) is edited and renamed to Clash_B, filed under T1105 where Clash_B lives.
    res = mine_api.replace_yara("Clash_A", ["T1059.001"], _yrule("Clash_B", "a2"), ["T1105"])
    assert "error" not in res, res
    assert res["clash"] == [{"technique": "T1105", "name": "Clash_B"}]
    # Editing a rule in place replaces itself: that is not a clash.
    res = mine_api.replace_yara("Clash_B", ["T1105"], _yrule("Clash_B", "b3"), ["T1105"])
    assert res["clash"] == []


def test_open_link_only_opens_youtube(mine_api, monkeypatch):
    import webbrowser
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda url, new=0: opened.append(url) or True)
    assert mine_api.open_link("https://youtu.be/q-vSnNs-37o") == {"ok": True}
    assert opened == ["https://youtu.be/q-vSnNs-37o"]
    for bad in ("http://youtu.be/x", "https://evil.example/x", "file:///etc/passwd", "https://u@youtu.be/x",
                "https://youtu.be:8443/x", "javascript:alert(1)"):
        assert "only YouTube links" in mine_api.open_link(bad)["error"], bad
    assert len(opened) == 1
