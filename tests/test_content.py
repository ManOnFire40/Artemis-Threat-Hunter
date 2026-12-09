from pathlib import Path

from artemis.compiler import compile_card
from artemis.library import load_techniques
from artemis.versions import load_vocabulary, load_versions

C = Path(__file__).resolve().parent.parent / "content"
fields, kinds = load_vocabulary(C)
versions = {v.id: v for v in load_versions(C)}

EXPECTED = {
    7: ["T1059.001", "T1059.003", "T1059.005", "T1047", "T1053.005", "T1543.003", "T1547.001", "T1546.003", "T1569.002", "T1204.002"],
    8: ["T1218.011", "T1218.010", "T1218.005", "T1218.007", "T1140", "T1562.001", "T1070.001", "T1036.005", "T1055", "T1112"],
    10: ["T1059.006", "T1059.007", "T1053.002", "T1547.004", "T1547.009", "T1546.008", "T1546.012", "T1546.015", "T1137.001", "T1505.003", "T1574.001", "T1574.011", "T1548.002", "T1197"],
    11: ["T1218.001", "T1218.002", "T1218.003", "T1218.009", "T1218.014", "T1127.001", "T1220", "T1027.010", "T1564.001", "T1564.004", "T1070.004", "T1070.006", "T1562.004", "T1562.002"],
    12: ["T1003.003", "T1003.004", "T1003.006", "T1558.003", "T1552.001", "T1552.002", "T1555.003", "T1110.003", "T1018", "T1016", "T1033", "T1069.002", "T1135", "T1518.001"],
    13: ["T1021.003", "T1021.006", "T1570", "T1550.002", "T1563.002", "T1560.001", "T1114.001", "T1090.001", "T1572", "T1102", "T1567.002", "T1048.003", "T1071.004", "T1049"],
    14: ["T1486", "T1489", "T1485", "T1529", "T1531", "T1098", "T1136.002", "T1037.001", "T1547.012", "T1547.005", "T1556.002", "T1484.001", "T1201", "T1546.010"],
    9: ["T1003.001", "T1003.002", "T1087.002", "T1482", "T1021.002", "T1021.001", "T1105", "T1219", "T1490", "T1136.001"],
}
BATCHES_DONE = [7, 8, 9, 10, 11, 12, 13, 14]  # Task 8 appends 8, Task 9 appends 9


def _load():
    return load_techniques([C / "techniques"], fields, event_kinds=kinds)


def test_all_load_without_errors():
    techs, errors = _load()
    assert errors == []


def test_expected_ids_present():
    techs, _ = _load()
    want = {i for b in BATCHES_DONE for i in EXPECTED[b]}
    assert want <= {t.id for t in techs}


def test_every_detection_renders_on_kata_7_1_and_6_0():
    techs, _ = _load()
    for tech in techs:
        for d in tech.detections:
            for vid in ("kata_7_1", "kata_6_0"):
                c = compile_card(d, tech.id, versions[vid])
                assert c.query or "not collected" in c.unavailable_reason, (tech.id, d.title, vid)


# A renderer may refuse a value it cannot express safely (no query is emitted); anything else is a bug.
REFUSALS = ("not collected", "wildcard in AQL LIKE", "wildcard", "cannot be expressed", "quote character")
SIEM_IDS = ["qradar_aql", "splunk_spl", "elastic_kql", "elastic_eql", "elastic_esql"]
EDR_IDS = ["crowdstrike_cql", "cortex_xql", "sentinelone_s1ql", "defender_xdr_kql", "sentinel_kql"]


def test_every_detection_renders_or_not_collected_on_all_siem_targets():
    techs, _ = _load()
    for tech in techs:
        for d in tech.detections:
            for vid in SIEM_IDS + EDR_IDS:
                c = compile_card(d, tech.id, versions[vid])
                assert c.query or any(r in c.unavailable_reason for r in REFUSALS), (tech.id, d.title, vid, c.unavailable_reason)
                assert bool(c.query) != bool(c.unavailable_reason)


def test_siem_coverage_floor():
    """Process-start detections must actually render on every SIEM (not just be 'not collected')."""
    techs, _ = _load()
    for vid in SIEM_IDS + EDR_IDS:
        rendered = [c for t in techs for d in t.detections if d.event == "process_start"
                    for c in [compile_card(d, t.id, versions[vid])] if c.query]
        total = sum(1 for t in techs for d in t.detections if d.event == "process_start")
        assert len(rendered) >= total * 0.6, (vid, len(rendered), total)
