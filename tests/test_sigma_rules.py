from pathlib import Path

import pytest
import yaml

from artemis.detection_ast import ast_to_json
from artemis.sigma import _Skip, convert_text
from artemis.sigma_bundle import build_bundle, load_bundle, load_bundle_rules
from artemis.sigma_rules import parse_sigma, rule_from_text, techniques_from_tags
from artemis.versions import load_vocabulary

import json

ROOT = Path(__file__).resolve().parent.parent
TAX = yaml.safe_load((ROOT / "content" / "sigma_taxonomy.yaml").read_text(encoding="utf-8"))
VOCAB, _ = load_vocabulary(ROOT / "content")

SEC = """title: User created
id: 11111111-1111-1111-1111-111111111111
tags:
  - attack.persistence
  - attack.t1136.001
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4720
  condition: selection
"""


def test_security_service_converts():
    ids, det = convert_text(SEC, "x", TAX, VOCAB)
    assert ids == ["T1136.001"] and det.event == "winlog"
    assert "winlog.event_id" in json.dumps(ast_to_json(det.ast))


def test_unmapped_service_skips():
    with pytest.raises(_Skip, match="unmapped logsource service powershell"):
        convert_text(SEC.replace("security", "powershell"), "x", TAX, VOCAB)


def test_parse_errors():
    rule, errs = parse_sigma("title: x\nlogsource: {}\n")
    assert rule is None and any("detection" in e for e in errs)
    rule, errs = parse_sigma("title: x\nfoo: [unclosed\n")
    assert rule is None and errs[0].startswith("line ")


def test_techniques_from_tags():
    assert techniques_from_tags({"tags": ["attack.t1059.001", "attack.execution", "attack.T1059.001", "attack.t1003"]}) \
        == ["T1059.001", "T1003"]


def test_rule_id_and_exact_text():
    crlf = SEC.replace("id: 11111111-1111-1111-1111-111111111111\n", "").replace("\n", "\r\n")
    a = rule_from_text(crlf, "mine")
    b = rule_from_text(crlf.replace("\r\n", "\n"), "mine")
    assert a.rule_id.startswith("sha256:") and a.rule_id == b.rule_id and len(a.rule_id) == 7 + 16
    assert a.text == crlf
    assert a.mapping == {"T1136.001": "tag attack.t1136.001"}
    c = rule_from_text("title: t\nlogsource: {product: windows}\ndetection: {s: {a: b}, condition: s}\n", "mine",
                       techniques=["t1003"])
    assert c.mapping == {"T1003": "filed by you"}
    with pytest.raises(ValueError):
        rule_from_text("title: x\n", "mine")


def test_bundle_rules(tmp_path):
    (tmp_path / "ok.yml").write_text(SEC, encoding="utf-8")
    skipped = SEC.replace("security", "powershell").replace("1111", "2222")
    (tmp_path / "skip.yml").write_text(skipped, encoding="utf-8")
    (tmp_path / "untagged.yml").write_text(SEC.replace("attack.t1136.001", "other"), encoding="utf-8")
    bundle = build_bundle([tmp_path], ROOT / "content" / "sigma_taxonomy.yaml", VOCAB, None)
    rules = {r["text"]: r for r in bundle["rules"]}
    assert set(rules) == {SEC, skipped}
    assert rules[SEC]["convert_error"] is None and rules[SEC]["license"] == "DRL 1.1"
    assert "powershell" in rules[skipped]["convert_error"]
    assert bundle["detections"][0]["rule_id"] == rules[SEC]["rule_id"]
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle))
    assert load_bundle(path)[0].detections[0].rule_id == rules[SEC]["rule_id"]
    loaded = load_bundle_rules(path)
    assert {r.text for r in loaded} == {SEC, skipped} and all(r.source == "sigmahq" for r in loaded)
    # old bundle without the new keys still loads
    old = {k: v for k, v in bundle.items() if k != "rules"}
    old["detections"] = [{k: v for k, v in d.items() if k != "rule_id"} for d in old["detections"]]
    path.write_text(json.dumps(old))
    assert load_bundle(path)[0].detections[0].rule_id is None
    assert load_bundle_rules(path) == [] and load_bundle_rules(tmp_path / "nope.json") == []


TAXP = ROOT / "content" / "sigma_taxonomy.yaml"


def test_bundle_keeps_crlf_text(tmp_path):
    crlf = SEC.replace("\n", "\r\n")
    (tmp_path / "a.yml").write_bytes(crlf.encode("utf-8"))
    bundle = build_bundle([tmp_path], TAXP, VOCAB, None)
    assert bundle["rules"][0]["text"] == crlf


def test_bad_date_never_raises(tmp_path):
    bad = SEC + "date: 2023-13-45\n"
    rule, errs = parse_sigma(bad)
    assert rule is None and errs and errs[0].startswith("line ")
    with pytest.raises(ValueError):
        rule_from_text(bad, "mine")
    (tmp_path / "bad.yml").write_text(bad)
    (tmp_path / "ok.yml").write_text(SEC)
    bundle = build_bundle([tmp_path], TAXP, VOCAB, None)
    assert len(bundle["rules"]) == 1 and bundle["rule_count"] == 1


def test_resolved_techniques(tmp_path):
    body = SEC.replace("  - attack.t1136.001\n", "  - attack.t1136.001\n  - attack.t1059.003\n  - attack.t9999\n")
    (tmp_path / "a.yml").write_text(body)
    gone = SEC.replace("attack.t1136.001", "attack.t9999").replace("1111", "3333")
    (tmp_path / "b.yml").write_text(gone)
    bundle = build_bundle([tmp_path], TAXP, VOCAB, {"T1136", "T1059.003"})
    by = {r["text"]: r for r in bundle["rules"]}
    assert by[body]["techniques"] == ["T1136.001", "T1059.003", "T9999"]
    assert by[body]["resolved_techniques"] == ["T1136", "T1059.003"]
    assert by[gone]["resolved_techniques"] == [] and by[gone]["convert_error"]
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle))
    loaded = {r.text: r for r in load_bundle_rules(path)}
    assert loaded[body].resolved_techniques == ["T1136", "T1059.003"]
    nocat = build_bundle([tmp_path], TAXP, VOCAB, None)
    assert all(r["resolved_techniques"] == r["techniques"] for r in nocat["rules"])


def test_titleless_tagged_rule_gets_record(tmp_path):
    (tmp_path / "notitle.yml").write_text(SEC.replace("title: User created\n", ""))
    bundle = build_bundle([tmp_path], TAXP, VOCAB, None)
    assert [r["title"] for r in bundle["rules"]] == ["notitle"] and bundle["rule_count"] == 1


def test_load_rules_skips_malformed_record(tmp_path):
    (tmp_path / "a.yml").write_text(SEC)
    bundle = build_bundle([tmp_path], TAXP, VOCAB, None)
    bundle["rules"].insert(0, {"rule_id": "x"})
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle))
    assert [r.text for r in load_bundle_rules(path)] == [SEC]


def test_deprecated_rule_listed(tmp_path):
    body = SEC.replace("title:", "status: deprecated\ntitle:")
    (tmp_path / "d.yml").write_text(body)
    bundle = build_bundle([tmp_path], TAXP, VOCAB, None)
    assert bundle["rules"][0]["convert_error"] == "status deprecated excluded"
