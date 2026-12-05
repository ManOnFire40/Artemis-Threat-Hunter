import json
from pathlib import Path

from artemis.bundle import build_payload
from artemis.myhunts import save_yara
from artemis.yara import build_yara_bundle

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"
KEYS = {"rule_id", "name", "text", "source", "author", "license", "reference", "mapping", "compiled_ok",
        "techniques"}


def test_store_yara_has_curated_rules_with_card_fields():
    p, store = build_payload(CONTENT)
    rules = store.yara("T1505.003")
    assert {r["name"] for r in rules} >= {"Artemis_Webshell_ASPX_Command_Exec", "Artemis_Webshell_PHP_Eval_Request",
                                          "Artemis_Webshell_JSP_Runtime_Exec"}
    for r in rules:
        assert KEYS <= set(r)
        assert r["source"] == "curated" and r["mapping"] == "curated"
        assert r["author"] == "Artemis" and r["license"] == "DRL 1.1" and r["reference"].startswith("https://")
        assert "T1505.003" in r["techniques"] and r["text"].lstrip().startswith(("rule", "import"))
    assert store.yara("T9999") == []
    assert p["yara_coverage"]["T1505.003"] == len(rules)
    assert p["errors"] == []


def test_payload_yara_not_applicable_and_ruling():
    p, store = build_payload(CONTENT)
    assert "T1016" in p["yara_not_applicable"] and p["yara_not_applicable"]["T1016"]
    assert "T1016" not in p["yara_coverage"] and store.yara("T1016") == []
    # listed as not applicable, yet it has mapped rules (Rubeus): the rules show, the list is only the empty-state reason
    assert "T1558.003" in p["yara_not_applicable"]
    assert any(r["name"] == "Artemis_Rubeus_Kerberos_Tool" for r in store.yara("T1558.003"))
    assert p["yara_coverage"]["T1558.003"] >= 1
    assert p["yara_coverage"]["T1550.002"] >= 1


def test_payload_yara_bundle_info_and_forge_rules(tmp_path):
    p, _ = build_payload(CONTENT)
    assert p["yara_bundle"] is None
    fx = ROOT / "tests" / "fixtures" / "yara"
    b = build_yara_bundle([fx / "mapped.yar", fx / "forge.yar"], CONTENT / "yara_attack_map.yaml", None, "DRL-1.1")
    bp = tmp_path / "yara_bundle.json"
    bp.write_text(json.dumps(b), encoding="utf-8")
    p, store = build_payload(CONTENT, yara_bundle_path=bp)
    assert p["yara_bundle"] == {"rule_count": b["rule_count"], "mapped_count": b["mapped_count"],
                                "generated": b["generated"]}
    forge = [r for t in p["yara_coverage"] for r in store.yara(t) if r["source"] == "yara-forge"]
    assert forge
    assert all(r["mapping"] for r in forge)


def test_corrupt_yara_bundle_is_ignored(tmp_path):
    bp = tmp_path / "yara_bundle.json"
    bp.write_text("{nope", encoding="utf-8")
    p, _ = build_payload(CONTENT, yara_bundle_path=bp)
    assert p["yara_bundle"] is None and p["errors"] == []


def test_my_yara_in_store_and_coverage(tmp_path):
    save_yara(tmp_path / "my-yara", "T1059.001",
              'rule Mine_X { strings: $a = "aa-marker" $b = "bb-marker" condition: all of them }')
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    mine = [r for r in store.yara("T1059.001") if r["source"] == "mine"]
    assert [r["name"] for r in mine] == ["Mine_X"]
    assert store.yara("T1059.001")[0]["source"] == "mine"  # the analyst's own rules come first
    assert p["yara_coverage"]["T1059.001"] == len(store.yara("T1059.001"))


def test_broken_my_yara_file_is_reported_not_fatal(tmp_path):
    d = tmp_path / "my-yara"
    d.mkdir()
    (d / "T1059.001.yar").write_text("rule Open { condition: true", encoding="utf-8")
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    assert any("T1059.001.yar" in e for e in p["errors"])
    assert all(r["source"] == "curated" for r in store.yara("T1059.001"))


# ---------------------------------------------------------------- Task 4: Sigma in the store, rules library

import time  # noqa: E402

from artemis.mysigma import save_sigma  # noqa: E402
from artemis.sigma_bundle import build_bundle  # noqa: E402
from artemis.sigma_rules import SigmaRule  # noqa: E402
from artemis.store import CardStore, sigma_empty_text  # noqa: E402
from artemis.versions import load_versions, load_vocabulary  # noqa: E402
from artemis.yara import YaraRule  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
MINE_SIGMA = """title: Mine Encoded PowerShell
id: aaaaaaaa-0000-4000-8000-000000000001
status: test
description: My own rule
author: me
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'zq-sigma-marker'
    condition: selection
level: high
"""


def _sigma_bundle(tmp_path):
    vocab = load_vocabulary(CONTENT)[0]
    b = build_bundle([FIX / "sigma"], CONTENT / "sigma_taxonomy.yaml", vocab, None)
    bp = tmp_path / "sigma_bundle.json"
    bp.write_text(json.dumps(b), encoding="utf-8")
    return bp


def test_mine_sigma_becomes_cards_and_counts_as_mine(tmp_path):
    save_sigma(tmp_path / "my-sigma", MINE_SIGMA, None)
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    assert p["errors"] == []
    cards = [c for c in store.get_cards("splunk_spl", "T1059.001") if c["source"] == "mine"]
    assert len(cards) == 1
    c = cards[0]
    assert c["note"] == 'From your Sigma rule "Mine Encoded PowerShell"'
    assert c["rule_id"] == "aaaaaaaa-0000-4000-8000-000000000001" and c["mode"] == "sigma"
    assert c["query"] and "zq-sigma-marker" in c["query"] and c["hunt_id"] is None
    assert p["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1
    rules = store.sigma("T1059.001")
    assert rules[0]["source"] == "mine" and rules[0]["title"] == "Mine Encoded PowerShell"
    assert rules[0]["text"] == MINE_SIGMA
    conv = rules[0]["conversion"]
    assert conv["splunk_spl"] == {"ok": True, "reason": None}
    assert conv["kedr_8_0"]["ok"] is False and conv["kedr_8_0"]["reason"]
    assert p["sigma_coverage"]["T1059.001"] == len(rules)


def test_mine_sigma_filed_by_technique_list_only(tmp_path):
    save_sigma(tmp_path / "my-sigma", MINE_SIGMA, ["T1003.001"])
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    assert any(c["source"] == "mine" for c in store.get_cards("kata_7_1", "T1003.001"))
    assert not any(c["source"] == "mine" for c in store.get_cards("kata_7_1", "T1059.001"))
    assert store.sigma("T1003.001")[0]["source"] == "mine"


def test_mine_sigma_under_unknown_technique_appears_in_catalog(tmp_path):
    text = MINE_SIGMA.replace("category: process_creation", "category: nonexistent_category")
    save_sigma(tmp_path / "my-sigma", text, ["T1999"])
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    assert "T1999" in {t["id"] for t in p["techniques"]} and p["sigma_coverage"]["T1999"] == 1


def test_mine_sigma_that_does_not_convert_still_listed(tmp_path):
    text = MINE_SIGMA.replace("category: process_creation", "category: nonexistent_category")
    save_sigma(tmp_path / "my-sigma", text, None)
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    assert not any(c["source"] == "mine" for c in store.get_cards("splunk_spl", "T1059.001"))
    r = store.sigma("T1059.001")[0]
    assert r["source"] == "mine" and "nonexistent_category" in r["convert_error"]
    assert all(not v["ok"] for v in r["conversion"].values())
    assert "T1059.001" not in p["coverage"]["splunk_spl"] or "mine" not in p["coverage"]["splunk_spl"]["T1059.001"]


def test_sigma_section_order_and_generated(tmp_path):
    save_sigma(tmp_path / "my-sigma", MINE_SIGMA.replace("t1059.001", "t1053.005"), None)
    p, store = build_payload(CONTENT, my_dir=tmp_path, bundle_path=_sigma_bundle(tmp_path))
    rules = store.sigma("T1053.005")
    srcs = [r["source"] for r in rules]
    assert srcs == sorted(srcs, key=["mine", "sigmahq", "generated"].index)
    assert {"mine", "sigmahq", "generated"} <= set(srcs)
    hq = next(r for r in rules if r["source"] == "sigmahq")
    assert hq["rule_id"] == "11111111-1111-4111-8111-111111111111"
    assert hq["conversion"]["kata_7_1"]["ok"] is True
    gen = next(r for r in rules if r["source"] == "generated")
    assert gen["author"] == "Artemis (generated)" and gen["license"] == "DRL 1.1"
    assert gen["mapping"]["T1053.005"].startswith("generated from curated detection")
    # the curated card links to its generated Sigma rule; the SigmaHQ card to its rule
    curated = [c for c in store.get_cards("kata_7_1", "T1053.005") if c["source"] == "curated"]
    assert {c["rule_id"] for c in curated} & {r["rule_id"] for r in rules if r["source"] == "generated"}
    auto = [c for c in store.get_cards("kata_7_1", "T1053.005") if c["source"] == "auto"]
    assert auto and auto[0]["rule_id"] == hq["rule_id"]


def test_built_once_hunt_gets_mine_sigma_rule(tmp_path):
    from artemis.myhunts import save_hunt
    save_hunt(tmp_path / "my-hunts", {
        "technique_id": "T1059.001", "title": "Built hunt Z", "mode": "build", "event": "process_start",
        "author": "hunter", "detection": {"selection": {"process.command_line|contains": "zq-built"},
                                          "condition": "selection"}})
    save_hunt(tmp_path / "my-hunts", {"technique_id": "T1059.001", "title": "Raw hunt Z", "mode": "raw",
                                      "raw_queries": {"splunk_spl": "index=zz"}})
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    assert p["errors"] == []
    mine = [r for r in store.sigma("T1059.001") if r["source"] == "mine"]
    assert [r["title"] for r in mine] == ["Built hunt Z"] and mine[0]["author"] == "hunter"
    assert not any("Raw hunt Z" in x for x in p["sigma_reasons"].get("T1059.001", []))


def test_payload_sigma_keys(tmp_path):
    bp = _sigma_bundle(tmp_path)
    p, store = build_payload(CONTENT, bundle_path=bp)
    for k in ("sigma_coverage", "sigma_not_applicable", "sigma_reasons", "rules_counts", "sigma_empty"):
        assert k in p, k
    n_hq = len(json.loads(bp.read_text(encoding="utf-8"))["rules"])
    assert n_hq >= 3 and p["rules_counts"]["sigma"]["sigmahq"] == n_hq and p["rules_counts"]["sigma"]["generated"] > 50
    assert p["rules_counts"]["yara"]["curated"] > 5
    assert set(p["sigma_coverage"]).isdisjoint(p["sigma_empty"])
    ids = {t["id"] for t in p["techniques"]}
    assert set(p["sigma_empty"]) == ids - set(p["sigma_coverage"])
    for tid, text in p["sigma_empty"].items():
        assert text.startswith(("Sigma doesn't apply: ", "No Windows Sigma rule", "No Sigma rules yet"))
    assert all(isinstance(v, list) and v for v in p["sigma_reasons"].values())
    assert p["sigma_coverage"] == store.sigma_coverage()


def test_sigma_empty_text_selection():
    na = {"T1595": "happens outside your environment's logs"}
    assert sigma_empty_text({"id": "T1595", "tactics": ["Reconnaissance"], "platforms": ["PRE"]}, na) == \
        "Sigma doesn't apply: happens outside your environment's logs"
    assert sigma_empty_text({"id": "T1583", "tactics": ["Resource Development"], "platforms": []}, {}) == \
        "Sigma doesn't apply: happens outside your environment's logs"
    assert sigma_empty_text({"id": "T1548.006", "tactics": ["Defense Evasion"], "platforms": ["macOS"]}, {}) == \
        "No Windows Sigma rule — Linux, macOS and cloud rules come with later phases"
    assert sigma_empty_text({"id": "T1059", "tactics": ["Execution"], "platforms": ["Windows", "Linux"]}, {}) == \
        "No Sigma rules yet"
    assert sigma_empty_text({"id": "T9999", "tactics": ["Execution"], "platforms": []}, {}) == "No Sigma rules yet"


def test_get_rule_conversion_map_has_all_targets(tmp_path):
    p, store = build_payload(CONTENT)
    gen = store.sigma("T1053.005")[0]
    full = store.get_rule("sigma", gen["key"])
    assert full["text"] == gen["text"]
    assert {v["id"] for v in p["versions"]} == set(full["conversion"])
    assert store.get_rule("sigma", gen["rule_id"])["rule_id"] == gen["rule_id"]
    assert store.get_rule("sigma", "nope") is None and store.get_rule("bogus", gen["key"]) is None
    y = store.list_rules("yara", limit=1)["items"][0]
    assert store.get_rule("yara", y["key"])["text"]


def test_yara_library_merges_identical_copies_ruling_p1(tmp_path):
    rule = 'rule Mine_Multi { strings: $a = "mm-marker" condition: $a }'
    save_yara(tmp_path / "my-yara", "T1059.001", rule)
    save_yara(tmp_path / "my-yara", "T1105", rule)
    save_yara(tmp_path / "my-yara", "T1003.001", 'rule Mine_Multi { strings: $a = "other" condition: $a }')
    p, store = build_payload(CONTENT, my_dir=tmp_path)
    rows = store.list_rules("yara", query="Mine_Multi")["items"]
    assert len(rows) == 2
    techs = sorted(r["techniques"] for r in rows)
    assert ["T1003.001"] in techs and ["T1059.001", "T1105"] in techs
    assert len({r["key"] for r in rows}) == 2
    assert p["rules_counts"]["yara"]["mine"] == 2


def _versions():
    return load_versions(CONTENT)


def _synthetic(n_sigma, n_yara):
    levels = ["informational", "low", "medium", "high", "critical"]
    sig = []
    for i in range(n_sigma):
        tid = f"T{1000 + i % 50}" + (".001" if i % 3 == 0 else "")
        src = ["sigmahq", "generated", "mine"][i % 3]
        text = (f"title: Rule {i:05d}\nid: id-{i:05d}\ndescription: Desc {i} first line\nauthor: a{i % 7}\n"
                f"tags: [attack.{tid.lower()}]\nlogsource: {{category: process_creation, product: windows}}\n"
                f"detection: {{sel: {{CommandLine|contains: 'needle{i}'}}, condition: sel}}\n" + "# pad\n" * 40)
        sig.append(SigmaRule(rule_id=f"id-{i:05d}", title=f"Rule {i:05d}", text=text, source=src,
                             author=f"a{i % 7}", level=levels[i % 5], status=["test", "stable"][i % 2],
                             tags=[f"attack.{tid.lower()}"], techniques=[tid],
                             mapping={tid: f"tag attack.{tid.lower()}"}, modified=f"2026-01-{1 + i % 28:02d}T00:00:00Z"))
    yar = []
    for i in range(n_yara):
        tid = f"T{1000 + i % 40}"
        text = f'rule Y_{i:05d} {{ meta: description = "yd {i}" strings: $a = "ystr{i}" condition: $a }}\n'
        yar.append(YaraRule(rule_id=f"y{i}", name=f"Y_{i:05d}", text=text, source=["curated", "yara-forge", "mine"][i % 3],
                            meta={"description": f"yd {i}"}, techniques=[tid], compiled_ok=[True, False, None][i % 3],
                            own_text=text))
    catalog = [{"id": f"T{1000 + k}", "name": f"Tech {k}", "tactics": ["Execution" if k % 2 else "Persistence"],
                "platforms": ["Windows"]} for k in range(50)]
    return CardStore([], _versions(), yar, sigma_rules=sig, catalog=catalog)


def test_list_rules_paging_filters_search_sort():
    store = _synthetic(150, 100)
    page = store.list_rules("sigma", offset=0, limit=20)
    assert page["total"] == 150 and len(page["items"]) == 20
    assert [r["title"] for r in page["items"]] == sorted(r["title"] for r in page["items"])
    assert page["items"][0]["title"] == "Rule 00000"
    nxt = store.list_rules("sigma", offset=140, limit=20)
    assert len(nxt["items"]) == 10 and nxt["total"] == 150
    row = page["items"][0]
    for k in ("key", "rule_id", "title", "name", "source", "techniques", "level", "status", "description",
              "converts_on", "author"):
        assert k in row, k
    assert row["description"] == "Desc 0 first line" and "text" not in row
    # search: title, id, technique, tag, author, text
    assert store.list_rules("sigma", query="rule 00042")["total"] == 1
    assert store.list_rules("sigma", query="ID-00042")["total"] == 1
    assert store.list_rules("sigma", query="needle149")["total"] == 1
    assert store.list_rules("sigma", query="a3")["total"] == len([i for i in range(150) if i % 7 == 3])
    assert store.list_rules("sigma", query="t1001.001")["total"] == len([i for i in range(150) if i % 50 == 1 and i % 3 == 0])
    # filters
    hq = store.list_rules("sigma", filters={"source": ["sigmahq"]}, limit=500)
    assert hq["total"] == 50 and all(r["source"] == "sigmahq" for r in hq["items"])
    lv = store.list_rules("sigma", filters={"level": ["high", "critical"]}, limit=500)
    assert lv["total"] == 60 and all(r["level"] in ("high", "critical") for r in lv["items"])
    st = store.list_rules("sigma", filters={"status": ["stable"]})
    assert st["total"] == 75
    tech = store.list_rules("sigma", filters={"technique": "T1001"}, limit=500)  # includes sub-techniques
    assert tech["total"] == 3 and {t for r in tech["items"] for t in r["techniques"]} == {"T1001", "T1001.001"}
    tac = store.list_rules("sigma", filters={"tactic": "Persistence"}, limit=500)
    assert tac["total"] == 75
    conv = store.list_rules("sigma", filters={"converts_on": {"target": "kata_7_1", "value": False}})
    assert conv["total"] == 150  # synthetic rules have no detection behind them
    assert store.list_rules("sigma", filters={"converts_on": {"target": "kata_7_1", "value": True}})["total"] == 0
    # sorts
    by_level = store.list_rules("sigma", sort="level", limit=500)["items"]
    assert by_level[0]["level"] == "critical" and by_level[-1]["level"] == "informational"
    by_src = store.list_rules("sigma", sort="source", limit=500)["items"]
    assert by_src[0]["source"] == "mine" and by_src[-1]["source"] == "generated"
    by_mod = store.list_rules("sigma", sort="modified", limit=500)["items"]
    assert by_mod[0]["modified"] >= by_mod[-1]["modified"]
    by_tech = store.list_rules("sigma", sort="technique", limit=500)["items"]
    assert by_tech[0]["techniques"][0] == "T1000"
    # yara
    y = store.list_rules("yara", filters={"compiled": "no"}, limit=500)
    assert y["total"] == len([i for i in range(100) if i % 3 == 1])
    assert all(r["compiled_ok"] is False for r in y["items"])
    assert store.list_rules("yara", filters={"compiled": "unknown"})["total"] == 33
    assert store.list_rules("yara", query="ystr99")["total"] == 1
    yr = store.list_rules("yara", limit=1)["items"][0]
    assert yr["description"] == "yd 0" and yr["name"] == "Y_00000" and "compiled_ok" in yr
    # bad input
    for bad in (dict(kind="nope"), dict(kind="sigma", sort="weird"), dict(kind="sigma", offset=-1),
                dict(kind="sigma", limit=0), dict(kind="sigma", filters={"level": "high"}),
                dict(kind="sigma", filters={"compiled": "maybe"})):
        try:
            store.list_rules(**bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad}")


def test_list_rules_fast_on_5000_rules():
    store = _synthetic(3000, 2000)
    store.list_rules("sigma", query="rule", sort="name", limit=100)  # warm caches
    best = 1.0
    for q in ("needle2999", "a3", "zzz-nothing"):
        t = time.perf_counter()
        res = store.list_rules("sigma", query=q, filters={"source": ["sigmahq", "mine"], "level": ["high"]},
                               sort="level", offset=0, limit=100)
        best = min(best, time.perf_counter() - t)
        assert res["total"] >= 0
    t = time.perf_counter()
    store.list_rules("yara", query="ystr", filters={"compiled": "yes"}, sort="name", offset=50, limit=100)
    assert best < 0.05 and time.perf_counter() - t < 0.05


def test_mine_hunt_sigma_resolved_against_catalog(tmp_path):
    import sys
    sys.path.insert(0, str(ROOT / "tests"))
    from test_app import _catalog_content
    from artemis.myhunts import save_hunt
    content = _catalog_content(tmp_path)
    save_hunt(tmp_path / "data" / "my-hunts", {
        "technique_id": "T1059.999", "title": "Sub not in catalog", "mode": "build", "event": "process_start",
        "detection": {"selection": {"process.command_line|contains": "zq-sub"}, "condition": "selection"}})
    p, store = build_payload(content, my_dir=tmp_path / "data")
    assert p["catalog_source"] == "mitre-attack-test"
    mine = [r for r in store.sigma("T1059") if r["source"] == "mine"]
    assert [r["title"] for r in mine] == ["Sub not in catalog"] and store.sigma("T1059.999") == []
    assert "T1059.999" not in p["sigma_coverage"]
