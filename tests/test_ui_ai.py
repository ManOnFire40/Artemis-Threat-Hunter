"""Black and red theme, the optional AI assistant, the industry filter, rule quality and rule health, in Chromium."""
import io
import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.test_ai_rules import GOOD_SIGMA  # noqa: E402
from tests.ui_harness import open_app, open_setting, open_view  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "intel"


class _Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def _claude(req):
    path = urllib.parse.urlsplit(req.full_url).path
    if path.endswith("/models"):
        return _Resp(json.dumps({"data": [{"id": "claude-opus-5-5"}]}).encode())
    text = "```yaml\n" + GOOD_SIGMA + "```\nWhy\n- specific"
    return _Resp(json.dumps({"content": [{"type": "text", "text": text}], "stop_reason": "end_turn"}).encode())


def test_black_and_red_theme_in_picker(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        pg.click("#settings-button")
        pg.get_by_role("menuitem", name="Appearance").click()
        pg.locator('.theme-option[data-theme="crimson"]').click()
        assert pg.evaluate("document.documentElement.dataset.theme") == "crimson"
        assert pg.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()") == "#e11d2e"
        assert json.loads((data / "settings.json").read_text())["theme"] == "crimson"
        assert not errors


def test_ai_is_off_by_default_then_drafts_a_rule_from_iocs(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_ANTHROPIC_API_KEY", raising=False)
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        api._ai_opener = _claude
        open_view(pg, "iocs")
        pg.fill("#iocs-view textarea", "evil-domain.example\n45.77.10.20")
        pg.locator("#iocs-view .card").first.wait_for()
        assert pg.get_by_role("button", name="Draft rule with AI").count() == 0   # no AI until a provider is set
        open_setting(pg, "AI assistant (optional)", "Choose an AI provider and key\u2026")
        pg.get_by_role("radio", name="Claude (Anthropic)").check()
        pg.locator("#tool-window input[type=password]").fill("sk-ant-test")
        pg.get_by_role("button", name="Use for this session").click()
        pg.locator("#tool-window", has_text="Ready: Claude").wait_for()
        assert "sk-ant-test" not in (data / "ai.json").read_text()
        pg.keyboard.press("Escape")
        pg.get_by_role("button", name="Draft rule with AI").click()
        pg.locator("#tool-window details", has_text="What will be sent").wait_for()
        pg.locator("#tool-window").get_by_role("button", name="Send to Claude (Anthropic)").click()
        pg.locator("#tool-window .quality-panel").wait_for()
        assert pg.locator("#tool-window .copy-button").count() >= 2            # copy the Sigma rule and the query
        assert not errors


def test_my_industry_filter(tmp_path):
    dialog = lambda kind, name="": [str(FIX / "sample-feed.xml")] if kind == "open_many" else None  # noqa: E731
    with open_app(sync_api, tmp_path, dialog=dialog) as (pg, api, data, errors):
        api.intel_import_files()
        api.intel_settings({"sectors": ["healthcare"]})
        open_view(pg, "news")
        pg.locator("#news-view .news-item").first.wait_for()
        assert pg.locator("#news-view .news-item").count() == 3
        pg.locator("#news-view").get_by_role("button", name="My industry").click()
        pg.wait_for_function("document.querySelectorAll('#news-view .news-item').length === 1")
        assert "LSASS" in pg.locator("#news-view .news-item").first.inner_text()
        assert pg.locator("#news-view .intel-badge.is-mine", has_text="Healthcare").count() == 1
        assert not errors


def test_rule_health_csv_and_rule_quality(tmp_path):
    now = datetime.now(timezone.utc)
    csv = tmp_path / "alerts.csv"
    csv.write_text("time,rule,verdict,host\n" + "".join(
        f"{(now - timedelta(hours=i)).strftime('%Y-%m-%dT%H:%M:%SZ')},Encoded PowerShell,false positive,SCCM-01\n"
        for i in range(30)), encoding="utf-8")
    dialog = lambda kind, name="": str(csv) if kind == "open" else None  # noqa: E731
    with open_app(sync_api, tmp_path, dialog=dialog) as (pg, api, data, errors):
        open_setting(pg, "SIEM and EDR connections", "Monitor deployed rules\u2026")
        pg.get_by_role("button", name="Import an alert export (CSV)\u2026").click()
        rule = pg.locator("#tool-window .rh-rule").first
        rule.wait_for()
        assert "Many false positives" in rule.inner_text() and "SCCM-01" in rule.inner_text()
        pg.keyboard.press("Escape")
        open_view(pg, "vendor")
        pg.locator("#vendor-view").get_by_role("button", name="Quality").first.click()
        pg.locator("#tool-window .quality-score").wait_for()
        assert int(pg.locator("#tool-window .quality-score").inner_text()) > 0
        assert not errors


# ---------------------------------------------------------------- optional AI features and the environment safeguard

def _smart_ai(calls):
    """A fake Claude that answers by task, read from the system prompt."""
    def opener(req):
        body = json.loads(req.data)
        calls.append(body)
        system = body.get("system") or ""
        system = system if isinstance(system, str) else json.dumps(system)
        if "explain threat hunting queries" in system:
            text = "## What it looks for\nWMI process creation."
        elif "threat hunting question" in system:
            text = json.dumps({"hypothesis": "Someone dumps LSASS memory.", "notes": "Check EDR too.",
                               "techniques": [{"id": "T1003.001", "why": "LSASS access"}, {"id": "T9999", "why": "made up"}]})
        elif "fix threat hunting queries" in system:
            text = "```\nindex=sysmon EventCode=1 Image=\"*\\\\wmic.exe\"\n```\nWhat changed\n- closed the quote"
        else:
            text = "Your coverage is thinnest in Exfiltration."
        return _Resp(json.dumps({"content": [{"type": "text", "text": text}], "stop_reason": "end_turn"}).encode())
    return opener


def _ai_factory(share=False):
    from artemis.app import Api

    def make(**kw):
        api = Api(**kw)
        api.ai_settings({"provider": "anthropic", "share_environment": share})
        api.ai_set_key("anthropic", "sk-ant-test")
        return api
    return make


def test_environment_safeguard_switch_defaults_off(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_ANTHROPIC_API_KEY", raising=False)
    with open_app(sync_api, tmp_path, api_factory=_ai_factory()) as (pg, api, data, errors):
        open_setting(pg, "AI assistant (optional)", "Choose an AI provider and key\u2026")
        box = pg.locator("#tool-window .ai-env")
        box.wait_for()
        assert not pg.locator("#ai-share-env").is_checked()
        assert "are ever sent to the AI" in box.inner_text()
        pg.locator("#ai-share-env").check()
        pg.locator("#tool-window .ai-env.is-on").wait_for()
        assert json.loads((data / "ai.json").read_text())["share_environment"] is True
        assert "sk-ant-test" not in (data / "ai.json").read_text()
        assert not errors


def test_explain_query_and_plan_from_a_question(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_ANTHROPIC_API_KEY", raising=False)
    calls = []
    with open_app(sync_api, tmp_path, api_factory=_ai_factory()) as (pg, api, data, errors):
        api._ai_opener = _smart_ai(calls)
        pg.fill("#search", "T1047")
        pg.locator("#techniques .technique[data-id='T1047']:visible").first.click()
        card = pg.locator("#detail .card").first
        assert card.locator(".copy-button").count() == 1                      # Copy stays
        card.get_by_role("button", name="Explain").click()
        pg.locator("#tool-window", has_text="WMI process creation").wait_for()
        pg.keyboard.press("Escape")
        open_view(pg, "plans")
        pg.locator("#plans-view .ai-hunt-box textarea").fill("Is anyone dumping LSASS?")
        pg.get_by_role("button", name="Plan it with AI").click()
        pg.locator("#plans-view .ai-hunt-why", has_text="T1003.001").wait_for()
        assert "T9999" in pg.locator("#plans-view .ai-hunt-box").inner_text()   # listed as left out
        pg.locator("#plans-view .camp-name").wait_for()
        assert pg.locator("#plans-view textarea.hyp-statement").input_value() == "Someone dumps LSASS memory."
        assert not errors


def test_triage_is_disabled_without_the_safeguard_and_chat_works(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_ANTHROPIC_API_KEY", raising=False)
    from tests.test_siem_live import Fake
    from tests.test_ui_features import _pick
    lines = json.dumps({"preview": False, "result": {"_time": "2026-12-09", "host": "WS-17", "Image": "powershell.exe"}})
    fake = Fake({("GET", "/services/server/info"): {}, ("POST", "/services/search/jobs/export"): lines})
    calls = []
    with open_app(sync_api, tmp_path, api_factory=_ai_factory()) as (pg, api, data, errors):
        api._live_opener = fake
        api._ai_opener = _smart_ai(calls)
        _pick(pg, "Splunk", "T1047")
        pg.locator("#detail .card .run-button").first.click()
        pg.fill("#live-window input[type=password]", "SECRET-TOKEN-123")
        pg.fill("#live-window .field[data-key=url] input", "https://splunk.example:8089")
        pg.locator("#live-window .button-primary", has_text="Connect").click()
        pg.wait_for_selector("#live-window .live-table td")
        tri = pg.locator("#live-window .ai-triage")
        assert "Let AI see my environment" in tri.inner_text()
        assert pg.get_by_role("button", name="Triage hits with AI").count() == 0
        pg.locator("#live-window .modal-foot .button", has_text="Close").click()
        open_setting(pg, "AI assistant (optional)", "Ask AI about your coverage, cases and intel\u2026")
        pg.locator("#tool-window textarea").fill("Where is my coverage weakest?")
        pg.locator("#tool-window").get_by_role("button", name="Send").click()
        pg.locator("#tool-window .ai-chat-msg.is-assistant", has_text="Exfiltration").wait_for()
        sent = json.dumps(calls)
        assert "WS-17" not in sent and "splunk.example" not in sent and "SECRET-TOKEN" not in sent
        assert calls and not errors


def test_fix_with_ai_in_convert(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_ANTHROPIC_API_KEY", raising=False)
    calls = []
    with open_app(sync_api, tmp_path, api_factory=_ai_factory()) as (pg, api, data, errors):
        api._ai_opener = _smart_ai(calls)
        open_view(pg, "convert")
        pg.locator("#convert-view select").first.select_option("splunk_spl")
        pg.locator("#convert-view textarea").first.fill('index=sysmon EventCode=1 Image="*\\wmic.exe')
        pg.locator("#convert-view .convert-error").get_by_role("button", name="Fix with AI").click()
        pg.locator("#tool-window").get_by_role("button", name="Fix it").click()
        pg.locator("#tool-window", has_text="What changed").wait_for()
        assert not errors
