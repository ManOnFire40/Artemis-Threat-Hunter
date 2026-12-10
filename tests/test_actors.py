"""Threat actor profiles (built-in from ATT&CK) and the Group-IB TI pull, with a fake API."""
import base64
import json

import pytest

from artemis import actors, gib
from artemis.app import Api, resource_path
from artemis.bundle import build_payload
from tests.test_siem_live import Fake

APT_ACTORS = {"count": 2, "seqUpdate": 11, "items": [
    {"id": "a1", "name": "Lazarus", "aliases": ["Hidden Cobra"], "country": "KP", "isAPT": True,
     "goals": ["Financial", "Espionage"], "description": {"en": "North Korean group."},
     "stat": {"sectors": ["financial"], "countries": ["KR", "US"], "dateFirstSeen": "2009-01-01",
              "reports": [{"id": "r9", "name": {"en": "Operation X"}, "datePublished": "2026-10-01"}]}},
    {"id": "a2", "name": "NewGroup77", "aliases": [], "country": "", "isAPT": True}]}
APT_THREATS = {"count": 2, "seqUpdate": 12, "items": [
    {"id": "t1", "title": "Lazarus targets crypto", "threatActor": {"id": "a1", "name": "Lazarus"},
     "mitreMatrix": [{"attackPatternId": "T1566.001", "attackTactic": "initial-access"},
                     {"attackPatternId": "T1047", "attackTactic": "execution"}]},
    {"id": "t2", "title": "NewGroup77 loader", "threatActor": {"id": "a2", "name": "NewGroup77"},
     "mitreMatrix": [{"attackPatternId": "mitre:T1059.001"}]}]}


def fake():
    empty = {"count": 0, "items": []}
    return Fake({("GET", "/api/v2/apt/threat_actor/updated"): APT_ACTORS, ("GET", "/api/v2/apt/threat/updated"): APT_THREATS,
                 ("GET", "/api/v2/hi/threat_actor/updated"): empty, ("GET", "/api/v2/hi/threat/updated"): empty})


@pytest.fixture()
def api(tmp_path):
    payload, store = build_payload(resource_path("content"), None, my_dir=tmp_path)
    a = Api(store=store, data_dir=tmp_path)
    a._live_opener = fake()
    return a


def test_builtin_profiles_have_ttps_and_a_hunt_plan(api):
    res = api.actors_list("splunk_spl")
    names = {a["name"] for a in res["actors"]}
    assert {"APT29", "Lazarus Group", "FIN7", "Volt Typhoon", "Scattered Spider"} <= names
    assert "MITRE ATT&CK" in res["builtin_source"]
    apt29 = next(a for a in res["actors"] if a["name"] == "APT29")
    assert apt29["techniques"] > 30 and apt29["huntable"] > 0 and apt29["origin"].startswith("Russia")
    full = api.actor_get(apt29["id"], "splunk_spl")
    assert full["techniques"][0]["name"] and any(t["queries"] for t in full["techniques"])
    plan = api.hypothesis_build("splunk_spl", None, apt29["id"])
    assert plan["actor"]["name"] == "APT29" and plan["steps"]
    assert any(g["name"] == "APT29" for g in api.campaign_groups()["groups"])


def test_gib_pull_preview_install_and_key_never_kept(api, tmp_path):
    assert api.gib_pull()["need"] == "gib"
    assert "https" in api.gib_connect("me@corp.com", "KEY-SECRET-1", "http://tap.example.com/api/v2")["error"]
    st = api.gib_connect("me@corp.com", "KEY-SECRET-1", "https://tap.group-ib.com/api/v2")
    assert st["connected"] and st["user"] == "me@corp.com" and "KEY-SECRET-1" not in json.dumps(st)
    sent = api._live_opener.calls[0]
    assert sent.headers["Authorization"] == "Basic " + base64.b64encode(b"me@corp.com:KEY-SECRET-1").decode()
    assert all(c.get_method() == "GET" for c in api._live_opener.calls)
    pv = api.gib_pull(["apt", "hi"], True)
    assert pv["threats"] == 2 and [a["name"] for a in pv["actors"]] == ["Lazarus", "NewGroup77"]
    laz = next(a for a in pv["actors"] if a["name"] == "Lazarus")
    assert laz["techniques"] == 2 and laz["known"]           # its alias Hidden Cobra is one of the built-in Lazarus Group
    assert not (tmp_path / "threat-actors").exists()          # nothing saved before the review
    assert api.actors_install(["a2"])["installed"] == 1
    saved = (tmp_path / "threat-actors" / "group-ib.json").read_text(encoding="utf-8")
    assert "NewGroup77" in saved and "KEY-SECRET-1" not in saved and "Lazarus" not in saved
    lst = api.actors_list("splunk_spl")
    ng = next(a for a in lst["actors"] if a["name"] == "NewGroup77")
    assert ng["source"] == "group-ib" and lst["imported"] == {"group-ib": 1}
    assert api.actor_get(ng["id"])["techniques"][0]["id"] == "T1059.001"
    plan = api.hypothesis_build("splunk_spl", None, ng["id"])
    assert plan["actor"]["name"] == "NewGroup77"
    assert api.gib_disconnect()["connected"] is False
    api.actors_forget("group-ib")
    assert not any(a["source"] == "group-ib" for a in api.actors_list()["actors"])


def test_parse_export_and_pagination():
    res = gib.parse_export([json.dumps(APT_ACTORS), json.dumps(APT_THREATS), "not json"])
    laz = res["actors"][0]
    assert laz["name"] == "Lazarus" and laz["techniques"] == ["T1047", "T1566.001"]
    assert laz["description"] == "North Korean group." and laz["targets"] == "financial, KR, US"
    assert laz["reports"][0]["name"] == "Operation X" and res["errors"] == ["file 3: not JSON"]
    pages = [{"seqUpdate": 1, "items": [{"id": str(i), "name": f"A{i}"} for i in range(100)]},
             {"seqUpdate": 2, "items": [{"id": "x", "name": "Last"}]}]

    class Client:
        def __init__(self):
            self.params = []

        def get_json(self, path, params):
            self.params.append(dict(params))
            return pages[len(self.params) - 1]
    c = gib.Connection("u", "k", "https://tap.group-ib.com/api/v2")
    c.client = Client()
    items = list(c.walk("apt/threat_actor"))
    assert len(items) == 101 and c.client.params[1]["seqUpdate"] == 1


def test_normalize_refuses_junk():
    assert actors.normalize({"name": ""}, "group-ib") is None
    p = actors.normalize({"name": "X", "id": "../../etc", "url": "javascript:alert(1)", "techniques": ["t1059", "nope"]},
                         "group-ib")
    assert p["id"] == "group-ib:x" and p["url"] == "" and p["techniques"] == ["T1059"]
