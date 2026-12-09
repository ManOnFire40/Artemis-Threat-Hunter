"""The IOCs, Campaigns and Coverage views and the Run / Export actions, end to end in Chromium."""
import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.ui_harness import open_app  # noqa: E402

MD5 = "44d88612fea8a8f36de82e1278abb02f"


def test_ioc_view_builds_queries_and_follows_the_platform(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        pg.click("#view-iocs")
        pg.fill("#ioc-input", f"{MD5}\n185.220.101[.]4\nhxxps://bad[.]example[.]com/a.exe")
        pg.wait_for_selector("#iocs-view .card")
        assert "4 indicators found" in pg.locator("#iocs-view .ioc-summary").inner_text()
        assert "for KATA 7.1" in pg.locator("#iocs-view .section-title").inner_text()
        assert f"MD5 == '{MD5}'" in pg.locator("#iocs-view .card .query").first.inner_text()
        assert pg.locator("#iocs-view .card .copy-button").count() >= 4      # Copy stays on every query
        pg.locator("#iocs-view .hint-chip", has_text="Microsoft Defender XDR").click()
        pg.wait_for_function("document.querySelector('#iocs-view .section-title').textContent.includes('Defender')")
        assert "DeviceNetworkEvents" in pg.locator("#iocs-view").inner_text()
        assert not errors


RULE = """title: Whoami run
id: 6c1a9b84-7e0d-4b27-9b9e-2a6c3fd4b111
status: test
description: whoami
author: me
date: 2026-12-09
tags:
  - attack.t1033
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\whoami.exe'
  condition: selection
falsepositives:
  - admins
level: low
"""


def test_sigma_check_lints_and_tests_pasted_events(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        pg.click("#settings-button")
        pg.get_by_role("menuitem", name="Check a Sigma rule…").click()
        ed = pg.locator("#sigma-editor")
        ed.locator("textarea.sigma-input").fill(RULE.replace("condition: selection", "condition: selection and sel2"))
        ed.locator(".lint-item.is-error", has_text="sel2").wait_for()
        ed.locator("textarea.sigma-input").fill(RULE)
        ed.locator(".check-badge.is-ok").wait_for()
        ed.get_by_role("button", name="Paste events").click()
        ed.locator(".sigma-test-input").fill('{"EventID": 1, "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe"}\n'
                                             '{"EventID": 1, "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe"}')
        ed.get_by_role("button", name="Test pasted events").click()
        ed.locator(".sigma-test-sum", has_text="1 event matched").wait_for()
        assert "2 events read" in ed.locator(".sigma-test-sum").inner_text()
        assert not errors
