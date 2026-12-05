import json
from pathlib import Path

import yaml

from artemis.detection_ast import ast_to_json
from artemis.sigma_bundle import build_bundle, load_bundle
from artemis.versions import load_vocabulary

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "sigma"
TAX = ROOT / "content" / "sigma_taxonomy.yaml"
VOCAB, _ = load_vocabulary(ROOT / "content")


def write_rule(folder, name, tags, rid="x", **extra):
    folder.mkdir(parents=True, exist_ok=True)
    body = {"title": name, "id": rid, "tags": tags, "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"s": {"Image|endswith": "\\a.exe"}, "condition": "s"}, **extra}
    (folder / f"{name}.yml").write_text(yaml.safe_dump(body))


def test_bundle_roundtrip(tmp_path):
    bundle = build_bundle([FIX], TAX, VOCAB, None)
    assert bundle["generated"].endswith("Z") and bundle["rule_count"] == 2
    assert len(bundle["skipped"]) == 4
    path = tmp_path / "sigma_bundle.json"
    path.write_text(json.dumps(bundle))
    techs = {t.id: t for t in load_bundle(path)}
    assert set(techs) == {"T1053.005", "T1547.001"}
    t = techs["T1053.005"]
    assert t.tactic == "Imported" and t.name == t.id
    d = t.detections[0]
    src = next(x for x in bundle["detections"] if x["techniques"] == ["T1053.005"])
    assert ast_to_json(d.ast) == src["ast"]
    assert d.source == "auto" and d.sigma_id == src["sigma_id"] and d.level == "medium"
    assert d.title == "Schtasks Persistence Creation" and d.event == "process_start"
    assert d.false_positives == "Software installers, Administrators"


def test_multi_tag_rule_listed_once(tmp_path):
    write_rule(tmp_path, "multi", ["attack.t1003", "attack.t1003.001"])
    bundle = build_bundle([tmp_path], TAX, VOCAB, None)
    assert bundle["rule_count"] == 1 and len(bundle["detections"]) == 1
    assert bundle["detections"][0]["techniques"] == ["T1003", "T1003.001"]
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle))
    techs = load_bundle(path)
    assert [t.id for t in techs] == ["T1003", "T1003.001"]


def test_bundle_deterministic_order_and_catalog(tmp_path):
    write_rule(tmp_path / "a", "z", ["attack.t1059"], rid="2")
    write_rule(tmp_path / "b", "y", ["attack.t1003"], rid="9")
    write_rule(tmp_path / "b", "w", ["attack.t1003"], rid="1")
    write_rule(tmp_path / "b", "v", ["attack.t7777"], rid="5")
    bundle = build_bundle([tmp_path / "b", tmp_path / "a"], TAX, VOCAB, {"T1003", "T1059"})
    assert [(d["techniques"][0], d["sigma_id"]) for d in bundle["detections"]] == [("T1003", "1"), ("T1003", "9"), ("T1059", "2")]
    assert len(bundle["skipped"]) == 1 and "T7777 not in ATT&CK catalog" in bundle["skipped"][0][1]
    again = build_bundle([tmp_path / "a", tmp_path / "b"], TAX, VOCAB, {"T1003", "T1059"})
    assert {k: v for k, v in again.items() if k != "generated"} == {k: v for k, v in bundle.items() if k != "generated"}


def test_load_bundle_missing_or_corrupt(tmp_path):
    assert load_bundle(tmp_path / "nope.json") == []
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert load_bundle(bad) == []
    bad.write_text(json.dumps({"detections": [{"techniques": ["T1"], "ast": {"zzz": 1}}]}))
    assert load_bundle(bad) == []
    bad.write_text("[1, 2]")
    assert load_bundle(bad) == []
