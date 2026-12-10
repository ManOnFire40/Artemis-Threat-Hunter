import json
from pathlib import Path

from artemis.catalog import build_catalog, load_catalog
from artemis.detection_ast import Cond
from artemis.library import Detection, Technique

FIX = Path(__file__).resolve().parent / "fixtures" / "attack" / "mini-enterprise.json"


def by_id(cat):
    return {t["id"]: t for t in cat["techniques"]}


def test_build_catalog_drops_deprecated_and_revoked():
    cat = build_catalog(FIX)
    assert [t["id"] for t in cat["techniques"]] == ["T1059", "T1059.001", "T1078", "T1595"]
    assert cat["source"] == "mitre-attack 15.1"


def test_multi_tactic_display_names_in_order():
    t = by_id(build_catalog(FIX))
    assert t["T1078"]["tactics"] == ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"]
    assert t["T1078"]["platforms"] == ["Windows", "Linux"]
    assert t["T1595"]["tactics"] == ["Reconnaissance"] and t["T1595"]["platforms"] == ["PRE"]


def test_subtechnique_parent():
    t = by_id(build_catalog(FIX))
    assert t["T1059.001"]["is_subtechnique"] is True and t["T1059.001"]["parent_id"] == "T1059"
    assert t["T1059"]["is_subtechnique"] is False and t["T1059"]["parent_id"] is None
    assert t["T1059.001"]["name"] == "PowerShell"


def test_source_falls_back_to_modified_date(tmp_path):
    data = json.loads(FIX.read_text())
    data["objects"] = [o for o in data["objects"] if o["type"] != "x-mitre-collection"]
    p = tmp_path / "s.json"
    p.write_text(json.dumps(data))
    assert build_catalog(p)["source"] == "mitre-attack 2024-06-01"


def tech(id_, tactic, name="N"):
    return Technique(id_, name, tactic, [Detection("t", "", "fp", "process_start", Cond("process.image", "eq", "a"))])


def test_fallback_when_missing(tmp_path):
    techs, source = load_catalog(tmp_path, [tech("T1059.001", "Execution", "PowerShell")],
                                 [tech("T1059.001", "Imported"), tech("T1003", "Imported")])
    assert source == "fallback"
    t = {x["id"]: x for x in techs}
    assert list(t) == ["T1003", "T1059.001"]
    assert t["T1059.001"] == {"id": "T1059.001", "name": "PowerShell", "tactics": ["Execution"], "platforms": ["Windows"],
                              "is_subtechnique": True, "parent_id": "T1059"}
    assert t["T1003"] == {"id": "T1003", "name": "T1003", "tactics": ["Imported"], "platforms": [],
                          "is_subtechnique": False, "parent_id": None}


def test_load_catalog_reads_file_and_ignores_corrupt(tmp_path):
    (tmp_path / "attack_catalog.json").write_text(json.dumps(build_catalog(FIX)))
    techs, source = load_catalog(tmp_path, [], [])
    assert source == "mitre-attack 15.1" and len(techs) == 4
    (tmp_path / "attack_catalog.json").write_text("{oops")
    assert load_catalog(tmp_path, [], [])[1] == "fallback"


def test_groups_with_their_techniques(tmp_path):
    from artemis.catalog import load_groups
    cat = build_catalog(FIX)
    # The deprecated group and the deprecated technique (T1086) are dropped.
    assert cat["groups"] == [{"id": "G0016", "name": "APT29", "aliases": ["Cozy Bear", "NOBELIUM"],
                              "techniques": ["T1059.001", "T1078"]}]
    (tmp_path / "attack_catalog.json").write_text(json.dumps(cat), encoding="utf-8")
    assert load_groups(tmp_path)[0]["name"] == "APT29"
    assert load_groups(tmp_path / "missing") == []
