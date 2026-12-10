from pathlib import Path

import pytest

from artemis.compiler import compile_card
from artemis.library import load_techniques
from artemis.versions import load_vocabulary, load_versions

C = Path(__file__).resolve().parent.parent / "content"
fields, kinds = load_vocabulary(C)
versions = {v.id: v for v in load_versions(C)}
techs = {t.id: t for t in load_techniques([C / "techniques"], fields, event_kinds=kinds)[0]}
SIEM_IDS = ["qradar_aql", "splunk_spl", "elastic_kql", "elastic_eql", "elastic_esql"]
LABELS = {"qradar_aql": "QRadar SIEM (AQL)", "splunk_spl": "Splunk SIEM (SPL)",
          "elastic_kql": "Elastic SIEM (KQL)", "elastic_eql": "Elastic SIEM (EQL)",
          "elastic_esql": "Elastic SIEM (ES|QL)"}
DIALECT = {"qradar_aql": "aql", "splunk_spl": "spl", "elastic_kql": "elastic_kql",
           "elastic_eql": "eql", "elastic_esql": "esql"}


def test_five_siem_targets_load():
    for order, vid in enumerate(SIEM_IDS, 1):
        v = versions[vid]
        assert (v.group, v.status, v.supported, v.order) == ("siem", "docs-only", True, order)
        assert v.label == LABELS[vid] and v.dialect == DIALECT[vid]
        assert v.sources and v.query_template and v.event_filters["process_start"]


def test_siem_after_kaspersky_in_order():
    ids = list(versions)
    assert ids[-10:-5] == SIEM_IDS


@pytest.mark.parametrize("vid", SIEM_IDS)
def test_fields_and_kinds_in_vocabulary(vid):
    v = versions[vid]
    assert set(v.fields) <= fields and set(v.event_filters) <= kinds
    assert set(v.field_overrides) <= kinds
    for over in v.field_overrides.values():
        assert set(over) <= fields


def test_elastic_targets_share_ecs_fields():
    base = versions["elastic_kql"].fields
    for vid in ("elastic_eql", "elastic_esql"):
        assert base.items() - versions[vid].fields.items() <= {("net.remote_port", "destination.port")}
    assert base["process.image"] == "process.executable"
    assert base["actor.image"] == "process.executable"


def test_console_input_mapped_nowhere():
    for vid in SIEM_IDS:
        assert versions[vid].event_filters.get("console_input") is None
        assert "console.input" not in versions[vid].fields


def test_templates_pinned():
    assert versions["elastic_esql"].query_template.startswith("FROM logs-* | WHERE {event_filter} AND {conditions}")
    assert versions["elastic_eql"].query_template == "{event_filter} and {conditions}"
    assert versions["elastic_eql"].event_filters["process_start"] == 'process where event.type == "start"'
    assert versions["elastic_kql"].event_filters["process_start"] == 'event.category : "process" and event.type : "start"'
    assert versions["splunk_spl"].query_template.startswith("index=* {event_filter} {conditions}")
    assert versions["qradar_aql"].query_template.endswith("LAST 7 DAYS")


def test_unverified_caveats_present():
    assert any("unverified" in c for c in versions["qradar_aql"].caveats)
    assert any("case-sensitive" in c for c in versions["elastic_kql"].caveats)


@pytest.mark.parametrize("vid", SIEM_IDS)
def test_t1053_005_renders(vid):
    t = techs["T1053.005"]
    card = compile_card(t.detections[0], t.id, versions[vid])
    assert card.query and card.unavailable_reason is None, vid
    assert card.query.count("(") == card.query.count(")")
