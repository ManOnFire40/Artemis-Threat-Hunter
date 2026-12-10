"""Hunt hypothesis builder."""
from artemis import app as appmod
from artemis import hypothesis
from artemis.app import Api


def test_single_technique_plan_orders_queries_and_lists_data_sources(tmp_path):
    api = Api(data_dir=tmp_path, dialog=lambda kind, name="": str(tmp_path / "plan.md"))
    plan = api.hypothesis_build("splunk_spl", ["t1047"])
    assert "error" not in plan, plan
    assert plan["title"].startswith("Is Windows Management Instrumentation (T1047)")
    assert "Splunk" in plan["statement"]
    assert [s["order"] for s in plan["steps"]] == list(range(1, len(plan["steps"]) + 1))
    assert plan["steps"][0]["card"]["source"] == "curated" and plan["steps"][0]["card"]["query"]
    ds = {d["kind"]: d for d in plan["data_sources"]}
    assert ds["process_start"]["collected"] and "T1047" in ds["process_start"]["techniques"]
    out = api.hypothesis_save("splunk_spl", ["T1047"], None, "My own hypothesis.")
    md = (tmp_path / "plan.md").read_text(encoding="utf-8")
    assert out["path"].endswith("plan.md") and "My own hypothesis." in md and "## Queries, in order" in md
    assert "```" in md and "- [ ] Supported" in md


def test_not_collected_data_is_called_out(tmp_path):
    api = Api(data_dir=tmp_path)
    plan = api.hypothesis_build("defender_xdr_kql", ["T1047", "T1070.001"])  # Defender has no Windows event logs
    assert plan["title"].startswith("Are 2 related techniques")
    assert any("not collected" in c.lower() or "cannot see" in c for c in plan["checks"]) or plan["no_query"]


def test_actor_plan_in_kill_chain_order(tmp_path, monkeypatch):
    group = {"id": "G9001", "name": "Test Bear", "aliases": ["Test Bear", "Cozy Test"],
             "techniques": ["T1003.001", "T1047", "T1059.001"]}
    monkeypatch.setattr(appmod, "load_groups", lambda content: [group])
    plan = Api(data_dir=tmp_path).hypothesis_build("splunk_spl", None, "G9001")
    assert plan["title"] == "Is Test Bear active in our environment?" and "Cozy Test" in plan["statement"]
    order = [s["technique_id"] for s in plan["steps"]]
    assert order.index("T1059.001") < order.index("T1003.001")   # Execution before Credential Access
    assert "error" in Api(data_dir=tmp_path).hypothesis_build("splunk_spl", None, "G9999")


def test_empty_choice_is_an_error(tmp_path):
    assert "error" in Api(data_dir=tmp_path).hypothesis_build("splunk_spl", [])
    assert hypothesis.collects(type("V", (), {"query_template": "x", "event_filters": {"dns": None}})(), "dns") is False
