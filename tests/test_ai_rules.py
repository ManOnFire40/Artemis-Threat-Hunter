"""Industry and region targeting, rule quality, backtests, rule health and the optional AI assistant."""
import io
import json
import os
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from artemis import ai as aimod
from artemis import intel_store as store
from artemis import intel_targets as targets
from artemis import rule_health as rh
from artemis import rule_quality as rq
from artemis.app import Api

CONTENT = Path(__file__).resolve().parent.parent / "content"

GOOD_SIGMA = """title: Encoded PowerShell started by Office
id: 5b3c1f0e-2a4d-4c55-9f1e-0d3a2b7c9e11
status: experimental
description: Word or Excel starts PowerShell with an encoded command
references:
  - https://example.org/report
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\\winword.exe'
      - '\\excel.exe'
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: ' -enc'
  filter:
    CommandLine|contains: 'C:\\Program Files\\Corp\\'
  condition: selection and not filter
falsepositives:
  - Admin scripts launched from Office macros
level: high
"""

WEAK_SIGMA = """title: cmd
logsource:
  product: windows
detection:
  selection:
    CommandLine|contains: 'a'
  condition: selection
"""


# ------------------------------------------------------------------------------------------------ targets

def test_targets_find_sectors_and_countries_not_attacker_origin():
    sectors, countries = targets.find(CONTENT, "Russian state hackers target Ukrainian energy companies and German banks")
    assert sectors == ["finance", "energy"] or set(sectors) == {"finance", "energy"}
    assert set(countries) == {"DE", "UA"}  # "Russian state hackers" is the origin, not a target


def test_targets_catalog_and_match():
    cat = targets.catalog(CONTENT)
    assert {"id": "finance", "label": cat["sectors"][[s["id"] for s in cat["sectors"]].index("finance")]["label"]} in cat["sectors"]
    assert any(r["id"] == "middle-east" for r in cat["regions"])
    assert any(c["code"] == "AE" for c in cat["countries"])
    item = {"sectors": ["finance"], "countries": ["AE"]}
    got = targets.matches(item, ["finance"], [], ["middle-east"], CONTENT)
    assert got["sectors"] and got["places"]
    assert targets.matches(item, ["energy"], ["US"], [], CONTENT) == {"sectors": [], "places": []}


def test_intel_config_validates_targets(tmp_path):
    from artemis import intel_map as imap
    m = imap.load_map(CONTENT)
    with pytest.raises(ValueError):
        store.save_config(tmp_path, m, {"sectors": ["finance", "Bad Id!"]})
    with pytest.raises(ValueError):
        store.save_config(tmp_path, m, {"countries": ["us"]})
    store.save_config(tmp_path, m, {"sectors": ["finance", "energy"], "countries": ["AE"], "regions": ["europe"]})
    cfg = store.load_config(tmp_path, m)
    assert cfg["sectors"] == ["finance", "energy"]
    assert cfg["countries"] == ["AE"]
    assert cfg["regions"] == ["europe"]


# ------------------------------------------------------------------------------------------------ rule quality

def test_sigma_quality_good_and_weak():
    good = rq.sigma(GOOD_SIGMA)
    assert good["grade"] == "Good" and good["score"] >= 85
    weak = rq.sigma(WEAK_SIGMA)
    assert weak["grade"] == "Weak"
    ids = {c["id"] for c in weak["checks"] if not c["ok"]}
    assert {"id", "technique", "level", "falsepositives", "short"} <= ids
    assert weak["fixes"] and all(isinstance(f, str) and f for f in weak["fixes"])
    assert rq.sigma(GOOD_SIGMA) == good  # fixed checks: same rule, same score


def test_query_quality_through_api(tmp_path):
    api = Api(data_dir=tmp_path)
    loose = api.rule_quality('index=* CommandLine="*a*"', "splunk_spl")
    tight = api.rule_quality('index=sysmon EventCode=1 ParentImage="*\\\\winword.exe" Image="*\\\\powershell.exe" '
                             'CommandLine="*-enc*" NOT User="svc_scan"', "splunk_spl")
    assert "error" not in loose and "error" not in tight, (loose, tight)
    assert tight["score"] > loose["score"]
    assert api.rule_quality("", "splunk_spl")["error"]
    assert api.rule_quality(GOOD_SIGMA)["kind"] == "sigma"


# ------------------------------------------------------------------------------------------------ backtest

def _run(n_noisy=60, n_other=6):
    now = datetime.now(timezone.utc)
    rows = []
    for i in range(n_noisy):
        rows.append([(now - timedelta(hours=i * 7)).strftime("%Y-%m-%dT%H:%M:%SZ"), "SCCM-01", "svc_sccm", f"id{i}"])
    for i in range(n_other):
        rows.append([(now - timedelta(hours=i * 11)).strftime("%Y-%m-%dT%H:%M:%SZ"), f"WS-{i}", f"user{i}", f"x{i}"])
    return {"columns": ["_time", "host", "user", "event_id"], "rows": rows, "truncated": False}


def test_backtest_summary_and_exclusions():
    res = rh.backtest(_run(), "spl", 30)
    assert res["count"] == 66 and res["per_day"] and res["verdict"] in ("noisy", "tune")
    cols = {x["column"]: x for x in res["exclusions"]}
    assert "host" in cols and cols["host"]["value"] == "SCCM-01"
    assert cols["host"]["clause"] == 'NOT host="SCCM-01"'
    assert all(n["column"] != "event_id" for n in res["noisy"])  # unique per row: not noise
    quiet = rh.backtest({"columns": ["_time"], "rows": [], "truncated": False}, "spl", 30)
    assert quiet["count"] == 0 and quiet["verdict"] == "quiet"


@pytest.mark.parametrize("dialect,expect", [
    ("spl", 'NOT host="a\\"b"'),
    ("kusto", '| where host != "a\\"b"'),
    ("aql", "AND NOT \"host\" = 'a\"b'"),
    ("esql", '| WHERE host != "a\\"b"'),
    ("elastic_kql", 'and not host: "a\\"b"'),
])
def test_exclusion_clause_escapes(dialect, expect):
    assert rh.exclusion_clause(dialect, "host", 'a"b') == expect


class FakeConn:
    def __init__(self, run):
        self._run, self.calls = run, []

    def run(self, query, dialect, window, limit):
        self.calls.append((query, dialect, window, limit))
        return self._run


def test_api_backtest_needs_connection_then_runs_30_days(tmp_path):
    api = Api(data_dir=tmp_path)
    res = api.backtest("splunk_spl", "index=sysmon EventCode=1")
    assert res.get("need") == "splunk"
    conn = FakeConn(_run())
    api._live["splunk"] = conn
    res = api.backtest("splunk_spl", "index=sysmon EventCode=1")
    assert res["count"] == 66
    assert conn.calls[0][2] == "30d" and conn.calls[0][3] == 1000


# ------------------------------------------------------------------------------------------------ rule health

def _csv():
    now = datetime.now(timezone.utc)
    lines = ["time,rule,verdict,host,user"]
    for i in range(40):
        lines.append(f"{(now - timedelta(hours=i * 5)).strftime('%Y-%m-%dT%H:%M:%SZ')},Encoded PowerShell,"
                     f"{'true positive' if i == 0 else 'false positive'},SCCM-01,svc_sccm")
    for i in range(3):
        lines.append(f"{(now - timedelta(days=i)).strftime('%Y-%m-%dT%H:%M:%SZ')},LSASS access,true positive,WS-{i},u{i}")
    lines.append(f"{(now - timedelta(days=200)).strftime('%Y-%m-%dT%H:%M:%SZ')},Old rule,false positive,h,u")
    return "\n".join(lines) + "\n"


def test_rule_health_from_csv():
    rules = {r["name"]: r for r in rh.from_csv(_csv(), 30)}
    assert "Old rule" not in rules  # outside the period
    ps = rules["Encoded PowerShell"]
    assert ps["status"] == "fp" and ps["fires"] == 40 and ps["fp"] == 39
    assert any("SCCM-01" in s["text"] for s in ps["suggestions"])
    assert rules["LSASS access"]["status"] == "ok"
    with pytest.raises(ValueError):
        rh.from_csv("a,b\n1,2\n", 30)


def test_rule_health_from_splunk_and_elastic():
    now = datetime.now(timezone.utc)
    entries = [{"name": "x", "content": {"savedsearch_name": "Brute force", "trigger_time": int((now - timedelta(hours=h)).timestamp())}}
               for h in range(0, 30 * 24, 1)]
    sp = rh.from_splunk(entries, 30)
    assert sp[0]["name"] == "Brute force" and sp[0]["status"] == "noisy"
    aggs = {"rules": {"buckets": [{"key": "Mimikatz", "doc_count": 12,
                                   "per_day": {"buckets": [{"key": now.strftime("%Y-%m-%dT00:00:00.000Z"), "doc_count": 12}]},
                                   "last": {"value_as_string": now.strftime("%Y-%m-%dT%H:%M:%S.000Z")},
                                   "status": {"buckets": [{"key": "closed", "doc_count": 10}, {"key": "open", "doc_count": 2}]},
                                   "reason": {"buckets": [{"key": "false_positive", "doc_count": 9}, {"key": "true_positive", "doc_count": 1}]},
                                   "host_name": {"buckets": [{"key": "WS-1", "doc_count": 11}]}}]}}
    el = rh.from_elastic(aggs, 30)
    assert el[0]["fires"] == 12 and el[0]["fp"] == 9 and el[0]["status"] == "fp"


def test_api_rule_health_import(tmp_path):
    p = tmp_path / "alerts.csv"
    p.write_text(_csv(), encoding="utf-8")
    api = Api(data_dir=tmp_path, dialog=lambda kind, name="": str(p) if kind == "open" else None)
    res = api.rule_health_import(30)
    assert res["source"] == "alerts.csv" and len(res["rules"]) == 2
    assert api.rule_health_live("splunk")["need"] == "splunk"


# ------------------------------------------------------------------------------------------------ AI

class Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


class FakeAI:
    def __init__(self, answer, status=200):
        self.answer, self.status, self.calls = answer, status, []

    def __call__(self, req):
        self.calls.append(req)
        if self.status != 200:
            raise urllib.error.HTTPError(req.full_url, self.status, "Unauthorized", {},
                                         io.BytesIO(json.dumps(self.answer).encode()))
        return Resp(json.dumps(self.answer).encode())


SIGMA_ANSWER = "Rule:\n\n```yaml\n" + GOOD_SIGMA + "```\n\nWhy\n- it is specific\n"


def test_anthropic_request_shape_and_fallbacks():
    f = FakeAI({"content": [{"type": "text", "text": "hello"}], "stop_reason": "end_turn"})
    a = aimod.Assistant("anthropic", "claude-opus-5-5", "sk-ant-secret", opener=f)
    out = a.complete("sys", "prompt")
    assert out["text"] == "hello"
    req = f.calls[0]
    assert req.full_url == "https://api.anthropic.com/v1/messages"
    h = {k.lower(): v for k, v in req.header_items()}
    assert h["x-api-key"] == "sk-ant-secret" and h["anthropic-version"] == aimod.ANTHROPIC_VERSION
    assert h["anthropic-beta"] == "server-side-fallback-2026-07-01"
    body = json.loads(req.data)
    assert body["model"] == "claude-opus-5-5" and body["fallbacks"] == "default" and body["system"] == "sys"
    assert "temperature" not in body


def test_anthropic_refusal_is_an_error():
    f = FakeAI({"content": [], "stop_reason": "refusal", "stop_details": {"category": "cyber"}})
    with pytest.raises(aimod.AIError, match="declined"):
        aimod.Assistant("anthropic", "claude-opus-5-5", "k", opener=f).complete("s", "p")


@pytest.mark.parametrize("provider,url,auth", [
    ("openai", "https://api.openai.com/v1/chat/completions", ("authorization", "Bearer sk-x")),
    ("grok", "https://api.x.ai/v1/chat/completions", ("authorization", "Bearer sk-x")),
    ("local", "http://localhost:11434/v1/chat/completions", None),
])
def test_chat_providers(provider, url, auth):
    f = FakeAI({"choices": [{"message": {"content": "ok"}}]})
    a = aimod.Assistant(provider, "some-model", "sk-x" if auth else "", opener=f)
    assert a.complete("s", "p")["text"] == "ok"
    req = f.calls[0]
    assert req.full_url == url
    h = {k.lower(): v for k, v in req.header_items()}
    if auth:
        assert h[auth[0]] == auth[1]
    else:
        assert "authorization" not in h
    msgs = json.loads(req.data)["messages"]
    assert msgs[0] == {"role": "system", "content": "s"}


def test_gemini_request():
    f = FakeAI({"candidates": [{"content": {"parts": [{"text": "hi"}]}}]})
    a = aimod.Assistant("gemini", "models/gemini-x", "g-key", opener=f)
    assert a.complete("s", "p")["text"] == "hi"
    req = f.calls[0]
    assert req.full_url.endswith("/v1beta/models/gemini-x:generateContent")
    assert dict((k.lower(), v) for k, v in req.header_items())["x-goog-api-key"] == "g-key"
    assert "key=" not in req.full_url  # the key goes in a header, never in the URL
    with pytest.raises(aimod.AIError):
        aimod.Assistant("gemini", "bad name/../x", "g", opener=f).complete("s", "p")


def test_key_never_in_errors():
    f = FakeAI({"error": {"message": "invalid key sk-ant-secret"}}, status=401)
    with pytest.raises(aimod.AIError) as e:
        aimod.Assistant("anthropic", "claude-opus-5-5", "sk-ant-secret", opener=f).complete("s", "p")
    assert "sk-ant-secret" not in str(e.value)
    with pytest.raises(aimod.AIError):
        aimod.Assistant("openai", "m", "")  # a key is needed
    with pytest.raises(aimod.AIError):
        aimod.Assistant("openai", "m", "a\nb")


def test_settings_validation(tmp_path):
    with pytest.raises(ValueError):
        aimod.save_settings(tmp_path, {"provider": "nope"})
    with pytest.raises(ValueError):
        aimod.save_settings(tmp_path, {"models": {"openai": "bad model; rm"}})
    with pytest.raises(ValueError, match="https"):
        aimod.save_settings(tmp_path, {"local_url": "http://10.0.0.5:11434/v1"})
    cfg = aimod.save_settings(tmp_path, {"provider": "local", "local_url": "http://127.0.0.1:1234/v1"})
    assert cfg["local_url"] == "http://127.0.0.1:1234/v1"


def test_extract_sigma():
    yml, rest = aimod.extract_sigma(SIGMA_ANSWER)
    assert yml.startswith("title: Encoded PowerShell") and "Why" in rest
    with pytest.raises(aimod.AIError):
        aimod.extract_sigma("no rule here")


def test_api_ai_is_optional_and_keys_stay_in_memory(tmp_path, monkeypatch):
    for p in aimod.PROVIDERS.values():
        monkeypatch.delenv(p["env"], raising=False)
    api = Api(data_dir=tmp_path)
    info = api.ai_info()
    assert info["provider"] == "" and info["ready"] is False
    assert api.ai_draft_rule("splunk_spl", {"text": "x"})["error"]
    api.ai_settings({"provider": "anthropic"})
    api.ai_set_key("anthropic", "sk-ant-secret")
    info = api.ai_info()
    assert info["ready"] is True
    assert "sk-ant-secret" not in json.dumps(info)
    assert "sk-ant-secret" not in (tmp_path / "ai.json").read_text()
    api.ai_set_key("anthropic", "")
    assert api.ai_info()["ready"] is False
    monkeypatch.setenv("ARTEMIS_ANTHROPIC_API_KEY", "env-key")
    assert [p for p in api.ai_info()["providers"] if p["id"] == "anthropic"][0]["key"] == "environment"


def test_api_ai_draft_rule_checks_and_converts(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_ANTHROPIC_API_KEY", raising=False)
    api = Api(data_dir=tmp_path)
    api.ai_settings({"provider": "anthropic"})
    api.ai_set_key("anthropic", "sk-ant-secret")
    f = FakeAI({"content": [{"type": "text", "text": SIGMA_ANSWER}], "stop_reason": "end_turn"})
    api._ai_opener = f
    mat = api.ai_material("splunk_spl", {"iocs": "evil.example\n1.2.3.4"})
    assert "evil.example" in mat["material"]
    res = api.ai_draft_rule("splunk_spl", {"iocs": "evil.example\n1.2.3.4"})
    assert "error" not in res, res
    assert res["sigma"].startswith("title:") and res["quality"]["grade"] == "Good"
    assert res["query"] and "powershell.exe" in res["query"].lower()
    sent = json.loads(f.calls[0].data)["messages"][0]["content"]
    assert "evil.example" in sent and "Splunk" in sent
    assert not list(tmp_path.glob("my-sigma/*"))  # nothing saved


def test_api_ai_briefing(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_OPENAI_API_KEY", raising=False)
    api = Api(data_dir=tmp_path)
    api.ai_settings({"provider": "openai", "models": {"openai": "gpt-test"}})
    api.ai_set_key("openai", "sk-x")
    api._ai_opener = FakeAI({"choices": [{"message": {"content": "## Act today\n- patch"}}]})
    res = api.ai_briefing(None)
    assert "error" in res or res["text"].startswith("## Act today")
