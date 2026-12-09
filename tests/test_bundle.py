import json
from pathlib import Path

from artemis.bundle import build_payload, override_dir, resource_path
from artemis.sigma import import_sigma_folder
from artemis.versions import load_vocabulary

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"
OVERRIDE = ROOT / "tests" / "fixtures" / "override"


def _sigma():
    fields, _ = load_vocabulary(CONTENT)
    return import_sigma_folder(ROOT / "tests" / "fixtures" / "sigma", CONTENT / "sigma_taxonomy.yaml", fields)


def test_base_payload():
    p, _ = build_payload(CONTENT)
    assert p["app"]["name"] == "Artemis Threat Hunter"
    assert [v["id"] for v in p["versions"]] == [
        "kata_7_1", "kata_7_0", "kata_6_1", "kata_6_0", "kata_5_1", "kata_5_0", "kedr_8_0",
        "qradar_aql", "splunk_spl", "elastic_kql", "elastic_eql", "elastic_esql",
        "sentinel_kql", "crowdstrike_cql", "cortex_xql", "sentinelone_s1ql", "defender_xdr_kql"]
    assert set(p["versions"][0]) == {"id", "label", "status", "supported", "unsupported_message",
                                     "group", "caveats"}
    assert p["coverage"]["kedr_8_0"] == {}  # supported, but no 8.0 EventType value is documented yet (ruling K1)
    assert p["versions"][6]["supported"] and p["versions"][6]["caveats"] == [
        "Escaping follows ClickHouse SQL rules (KEDR Expert 8.0 runs on OSMP/KUMA); check one query in your console."]
    assert p["errors"] == [] and p["sigma"] is None
    ids = [t["id"] for t in p["techniques"]]
    assert ids == sorted(ids)
    assert set(p["techniques"][0]) == {"id", "name", "tactics", "platforms", "is_subtechnique", "parent_id"}
    json.dumps(p)


def test_override_replaces_and_reports():
    p, _ = build_payload(CONTENT, override=OVERRIDE)
    names = {t["id"]: t["name"] for t in p["techniques"]}
    assert names["T1053.005"] == "Scheduled task (override)"
    assert len(p["errors"]) == 1 and "broken.yaml" in p["errors"][0]


def test_sigma_merge():
    report = _sigma()
    before = [len(t.detections) for t in report.techniques]
    base, base_store = build_payload(CONTENT)
    p, store = build_payload(CONTENT, sigma=report)
    assert [len(t.detections) for t in report.techniques] == before
    names = {t["id"]: t for t in p["techniques"]}
    assert names["T1053.005"]["name"] == "Scheduled Task"
    cards = store.get_cards("kata_7_1", "T1053.005")
    assert len(cards) == len(base_store.get_cards("kata_7_1", "T1053.005")) + 1
    assert any(c["source"] == "auto" for c in cards)
    assert p["coverage"]["kata_7_1"]["T1053.005"]["auto"] >= 1
    assert p["sigma"]["converted"] == report.converted
    assert all(isinstance(s, list) for s in p["sigma"]["skipped"])
    json.dumps(p)


def test_paths():
    assert resource_path("content") == ROOT / "content"
    assert override_dir() is None


def test_coverage_counts_only_available_cards():
    from artemis.library import Detection, Technique
    from artemis.detection_ast import Cond
    from artemis.store import CardStore
    from artemis.versions import load_versions
    versions = load_versions(CONTENT)
    ok = Detection("a", "d", "fp", "process_start", Cond("process.image", "endswith", "\\a.exe"))
    bad = Detection("b", "d", "fp", "process_start", Cond("process.image", "endswith", "\\a.exe"),
                    source="auto")
    bad.event = "no_such_event"
    store = CardStore([Technique("T1", "n", "Execution", [ok, bad])], versions)
    cov = store.coverage("splunk_spl")
    assert cov == {"T1": {"curated": 1, "auto": 0}}
    assert store.coverage("kedr_8_0") == {}
    assert len(store.get_cards("kata_7_1", "T1")) == 2
    assert store.get_cards("kata_7_1", "T404") == [] and store.get_cards("nope", "T1") == []


def test_multi_tactic_counted_once_per_technique(tmp_path):
    import shutil
    content = tmp_path / "content"
    shutil.copytree(CONTENT, content)
    cat = {"source": "t", "techniques": [
        {"id": "T1053.005", "name": "Scheduled Task", "tactics": ["Execution", "Persistence"],
         "platforms": ["Windows"], "is_subtechnique": True, "parent_id": "T1053"}]}
    (content / "attack_catalog.json").write_text(json.dumps(cat))
    p, _ = build_payload(content)
    assert [t["id"] for t in p["techniques"]].count("T1053.005") == 1
    tech = next(t for t in p["techniques"] if t["id"] == "T1053.005")
    assert tech["tactics"] == ["Execution", "Persistence"]
    assert p["coverage"]["kata_7_1"]["T1053.005"]["curated"] >= 1
    assert p["catalog_source"] == "t"
    assert any(t["id"] != "T1053.005" for t in p["techniques"])  # curated ids missing from the catalog still appear


def test_payload_has_no_cards_key_and_has_coverage_for_all_targets():
    p, _ = build_payload(CONTENT)
    assert "cards" not in p
    assert len(p["coverage"]) == 17 and set(p["coverage"]) == {v["id"] for v in p["versions"]}
    assert p["coverage"]["splunk_spl"]
    assert p["bundle"] is None
    assert all(n > 0 for per in p["coverage"].values() for c in per.values() for n in [c["curated"] + c["auto"]])


def test_fallback_catalog_flag():
    p, _ = build_payload(CONTENT)
    assert p["catalog_source"] == "fallback"


def test_bundle_info_and_merge(tmp_path):
    from artemis.sigma_bundle import build_bundle
    fields, _ = load_vocabulary(CONTENT)
    bundle = build_bundle([ROOT / "tests" / "fixtures" / "sigma"], CONTENT / "sigma_taxonomy.yaml", fields, None)
    bp = tmp_path / "sigma_bundle.json"
    bp.write_text(json.dumps(bundle))
    p, store = build_payload(CONTENT, bundle_path=bp)
    assert p["bundle"] == {"rule_count": bundle["rule_count"], "generated": bundle["generated"]}
    assert p["coverage"]["kata_7_1"]["T1053.005"]["auto"] >= 1
    assert any(c["source"] == "auto" for c in store.get_cards("kata_7_1", "T1053.005"))


def test_perf_2000_detections():
    import time
    from artemis.library import Detection, Technique, load_techniques
    from artemis.sigma import ImportReport
    fields, kinds = load_vocabulary(CONTENT)
    curated, _ = load_techniques([CONTENT / "techniques"], fields, kinds)
    proto = next(d for t in curated for d in t.detections)
    rep = ImportReport()
    for i in range(500):
        dets = [Detection(f"d{i}-{k}", "desc", "fp", proto.event, proto.ast, source="auto",
                          sigma_id=f"id-{i}-{k}", level="medium", status="stable") for k in range(4)]
        rep.techniques.append(Technique(f"T{9000 + i}", f"T{9000 + i}", "Imported", dets))
    t0 = time.perf_counter()
    p, store = build_payload(CONTENT, sigma=rep)
    build_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    cards = store.get_cards("splunk_spl", "T9100")
    get_s = time.perf_counter() - t0
    assert len(cards) == 4
    assert build_s < 3.0, build_s
    assert get_s < 0.05, get_s
    print(f"perf build={build_s:.3f}s get_cards={get_s * 1000:.3f}ms")


def test_my_dir_merges_mine_into_payload(tmp_path):
    from artemis import myhunts
    d = tmp_path / "data"
    (d / "my-hunts").mkdir(parents=True)
    myhunts.save_hunt(d / "my-hunts", {"technique_id": "T1059.001", "title": "m", "mode": "raw",
                                       "raw_queries": {"splunk_spl": "q"}})
    (d / "my-hunts" / "T1003.yaml").write_text("hunts: [\n", encoding="utf-8")
    p, store = build_payload(CONTENT, my_dir=d)
    assert p["app"]["data_dir"] == str(d)
    assert p["coverage"]["splunk_spl"]["T1059.001"]["mine"] == 1
    assert any("T1003.yaml" in e for e in p["errors"])
    name = next(t["name"] for t in p["techniques"] if t["id"] == "T1059.001")
    assert name != "T1059.001"
    assert "data_dir" not in build_payload(CONTENT)[0]["app"]
    assert "mine" not in build_payload(CONTENT)[0]["coverage"]["splunk_spl"].get("T1059.001", {})


def test_mine_for_uncatalogued_technique_appears(tmp_path):
    from artemis import myhunts
    d = tmp_path / "data"
    (d / "my-hunts").mkdir(parents=True)
    myhunts.save_hunt(d / "my-hunts", {"technique_id": "T1999.999", "title": "m", "mode": "raw",
                                       "raw_queries": {"splunk_spl": "q"}})
    p, store = build_payload(CONTENT, my_dir=d)
    assert any(t["id"] == "T1999.999" for t in p["techniques"])
    assert store.get_cards("splunk_spl", "T1999.999")[0]["source"] == "mine"


def test_generated_from_hunt_flag(tmp_path):
    from artemis import myhunts
    d = tmp_path / "data"
    (d / "my-hunts").mkdir(parents=True)
    myhunts.save_hunt(d / "my-hunts", {"technique_id": "T1059.001", "title": "from hunt", "mode": "build", "description": "d", "false_positives": "fp",
        "event": "process_start", "detection": {"sel": {"process.command_line|contains": ["zz"]}, "condition": "sel"}})
    p, store = build_payload(CONTENT, my_dir=d)
    rules = [r for r in store._sigma_list if r["source"] == "mine"]
    assert rules and all(r["from_hunt"] is True and r["license"] is None for r in rules)
    assert all(not r.get("from_hunt") for r in store._sigma_list if r["source"] != "mine")
