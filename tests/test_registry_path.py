from pathlib import Path

import pytest
import yaml

from artemis.compiler import compile_card
from artemis.library import load_techniques
from artemis.versions import load_vocabulary, load_versions

C = Path(__file__).resolve().parent.parent / "content"
fields, kinds = load_vocabulary(C)
versions = {v.id: v for v in load_versions(C)}
techs = {t.id: t for t in load_techniques([C / "techniques"], fields, event_kinds=kinds)[0]}

# curated "path form" detections: technique id -> detection index
PATH_FORMS = {"T1037.001": 0, "T1137.001": 1, "T1546.010": 0, "T1547.005": 0,
              "T1547.012": 0, "T1556.002": 0, "T1562.002": 2, "T1562.004": 2}


def test_registry_path_in_vocabulary():
    assert "registry.path" in fields


@pytest.mark.parametrize("vid,mapped", [("splunk_spl", "TargetObject"), ("elastic_kql", "registry.path"),
                                        ("elastic_eql", "registry.path"), ("elastic_esql", "registry.path")])
def test_registry_path_mapping(vid, mapped):
    assert versions[vid].fields["registry.path"] == mapped


@pytest.mark.parametrize("vid", ["kata_7_1", "kata_7_0", "kata_6_1", "kata_6_0", "kata_5_1", "kata_5_0", "qradar_aql"])
def test_registry_path_unmapped_on_kata_and_qradar(vid):
    assert "registry.path" not in versions[vid].fields


@pytest.mark.parametrize("tid,idx", PATH_FORMS.items())
def test_path_form_cards(tid, idx):
    det = techs[tid].detections[idx]
    assert det.title.endswith("(registry path form)")
    for vid in ("kata_7_1", "kata_6_0", "qradar_aql"):
        c = compile_card(det, tid, versions[vid])
        assert c.query is None and "not collected" in c.unavailable_reason, (tid, vid)
    assert "TargetObject" in compile_card(det, tid, versions["splunk_spl"]).query
    assert "registry.path" in compile_card(det, tid, versions["elastic_kql"]).query


def test_value_name_siblings_still_serve_kata():
    c = compile_card(techs["T1037.001"].detections[1], "T1037.001", versions["kata_7_1"])
    assert c.query and "RegistryValueName" in c.query


def test_no_curated_registry_key_endswith():
    """registry.key excludes the value name on KATA; an endswith on it is a value-name match that never fires."""
    for t in techs.values():
        for d in t.detections:
            assert "registry.key|endswith" not in _dump(d.ast), (t.id, d.title)


def _dump(node):
    from artemis.detection_ast import Cond, Not
    if isinstance(node, Cond):
        return f"{node.field}|{node.op}"
    if isinstance(node, Not):
        return _dump(node.child)
    return " ".join(_dump(c) for c in node.children)
