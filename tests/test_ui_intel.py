"""The Intel feed and News tabs, end to end in Chromium, with the sample feed files imported offline."""
import webbrowser
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.ui_harness import open_app, open_setting, open_view  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "intel"
FILES = ["kev-sample.json", "cve5-sample.json", "sample-feed.xml", "otx-sample.json", "attack-sample.json", "epss-sample.csv"]


def _dialog(kind, name=""):
    return [str(FIX / n) for n in FILES] if kind == "open_many" else None


def _with_feed(api):
    res = api.intel_import_files()
    assert all("error" not in f for f in res["files"]), res


def test_intel_tab_lists_and_builds_a_cve_hunt_plan(tmp_path):
    with open_app(sync_api, tmp_path, dialog=_dialog) as (pg, api, data, errors):
        _with_feed(api)
        open_view(pg, "intel")
        first = pg.locator("#intel-view .intel-item").first
        first.wait_for()
        assert "CVE-2024-3400" in first.inner_text()                      # KEV + EPSS rank it first
        first.click()
        pg.locator("#intel-view .intel-badge", has_text="KEV").first.wait_for()
        assert pg.locator("#intel-view .intel-view-source").count() == 1       # every item links to its source
        pg.get_by_role("button", name="Build hunt plan").click()
        pg.locator("#plans-view .hyp-statement").wait_for()
        assert "CVE-2024-3400" in pg.locator("#plans-view .hyp-statement").input_value()
        assert pg.locator("#plans-view .hyp-step .card .copy-button").count() >= 1   # Copy stays on every query
        assert not errors


def test_news_tab_reads_article_with_plan_and_view_source(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda url, new=0: opened.append(url) or True)
    with open_app(sync_api, tmp_path, dialog=_dialog) as (pg, api, data, errors):
        _with_feed(api)
        pg.keyboard.press("g")
        pg.keyboard.press("n")
        row = pg.locator("#news-view .news-item", has_text="LSASS")
        row.wait_for()
        assert row.locator(".intel-badge", has_text="Hunt plan").count() == 1
        row.click()
        pg.locator("#news-view .news-title", has_text="LSASS").wait_for()
        assert pg.locator("#news-view .news-article p").count() >= 1           # the article is readable in the tab
        assert "APT29" in pg.locator("#news-view .news-found").inner_text()
        pg.locator("#news-view .intel-view-source").click()
        pg.locator("#news-view .news-source .link-button").click()
        pg.wait_for_timeout(200)
        assert len(opened) == 2 and opened[0].startswith("https://research.example.org/")
        pg.locator("#news-view button", has_text="Build hunt plan").click()
        pg.locator("#plans-view .hyp-statement").wait_for()
        assert pg.locator("#plans-view .hyp-step").count() >= 1
        # an article with nothing to hunt says why instead of building an empty plan
        open_view(pg, "news")
        pg.locator("#news-view .news-item", has_text="roundup").click()
        pg.locator("#news-view .intel-plan-note").wait_for()
        assert pg.locator("#news-view button", has_text="Build hunt plan").is_disabled()
        assert not errors


def test_intel_settings_group_opens_sources(tmp_path):
    with open_app(sync_api, tmp_path, dialog=_dialog) as (pg, api, data, errors):
        open_setting(pg, "Threat intel feeds", "Choose sources, news feeds and API keys\u2026")
        win = pg.locator("#intel-window")
        win.wait_for(state="visible")
        assert "CISA KEV" in win.inner_text() and "NVD" in win.inner_text()
        assert not errors
