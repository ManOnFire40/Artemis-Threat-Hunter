"""Black and red theme, the optional AI assistant, the industry filter, rule quality and rule health, in Chromium."""
import io
import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.test_ai_rules import GOOD_SIGMA  # noqa: E402
from tests.ui_harness import open_app, open_setting  # noqa: E402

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
        pg.click("#view-iocs")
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
        pg.click("#view-news")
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
        pg.click("#view-vendor")
        pg.locator("#vendor-view").get_by_role("button", name="Quality").first.click()
        pg.locator("#tool-window .quality-score").wait_for()
        assert int(pg.locator("#tool-window .quality-score").inner_text()) > 0
        assert not errors
