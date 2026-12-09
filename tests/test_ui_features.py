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


def test_campaign_create_track_and_copy(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        pg.click("#view-campaigns")
        pg.get_by_role("button", name="New campaign").click()
        body = pg.locator("#campaigns-view")
        body.get_by_role("textbox", name="Name").fill("APT29 pack")
        body.locator(".camp-paste").fill("The actor ran T1059.001 then dumped LSASS (T1003.001).")
        body.get_by_role("button", name="Add techniques").click()
        body.locator(".camp-chips .tech-chip").nth(1).wait_for()
        body.get_by_role("button", name="Create campaign").click()
        body.locator(".camp-tech").nth(1).wait_for()
        assert "0/2 hunted" in body.locator(".camp-item").inner_text()
        body.locator(".camp-tech").first.get_by_role("radio", name="Findings").click()
        body.locator(".camp-item", has_text="1/2 hunted").wait_for()
        assert body.locator(".camp-stat.is-findings .camp-stat-num").inner_text() == "1"
        body.locator(".camp-tech-head").first.click()
        body.locator(".camp-cards .card .copy-button").first.wait_for()   # Copy stays on every query
        saved = list((data / "my-campaigns").glob("cmp_*.json"))
        assert len(saved) == 1 and '"status": "findings"' in saved[0].read_text(encoding="utf-8")
        assert not errors


def test_coverage_matrix_compare_and_navigator_layer(tmp_path):
    out = tmp_path / "layer.json"
    with open_app(sync_api, tmp_path, dialog=lambda kind, name="": str(out)) as (pg, api, data, errors):
        pg.click("#view-coverage")
        pg.locator("#coverage-view .cov-cell").first.wait_for()
        assert "techniques have a query on KATA 7.1" in pg.locator("#coverage-view .cov-summary").inner_text()
        assert pg.locator("#coverage-view .cov-col").count() >= 10
        pg.get_by_role("radio", name="Compare platforms").click()
        assert pg.locator("#coverage-view .cov-row").count() == 17
        pg.locator("#coverage-view .cov-platform-btn", has_text="Microsoft Sentinel (KQL)").click()
        pg.wait_for_function("document.querySelector('#platform-name').textContent.includes('Sentinel')")
        assert pg.locator("#coverage-view .cov-matrix").count() == 1
        pg.get_by_role("button", name="ATT&CK Navigator layer").click()
        pg.wait_for_function("document.querySelector('#toast') && !document.querySelector('#toast').hidden")
        import json
        layer = json.loads(out.read_text(encoding="utf-8"))
        assert layer["domain"] == "enterprise-attack" and layer["techniques"]
        assert "Sentinel" in layer["name"]
        pg.locator("#coverage-view .cov-cell").first.click()
        assert pg.locator("#techniques-view").is_visible()
        assert not errors


def test_sigma_sync_from_a_local_folder(tmp_path):
    repo = tmp_path / "repo" / "rules"
    repo.mkdir(parents=True)
    (repo / "a.yml").write_text(
        "title: Synced rule\nid: 44444444-4444-4444-8444-444444444444\nlogsource:\n  category: process_creation\n"
        "  product: windows\ndetection:\n  sel:\n    Image|endswith: '\\\\evil.exe'\n  condition: sel\n"
        "tags:\n  - attack.t1059.001\n", encoding="utf-8")
    with open_app(sync_api, tmp_path, dialog=lambda kind, name="": str(tmp_path / "repo")) as (pg, api, data, errors):
        pg.click("#settings-button")
        pg.get_by_role("menuitem", name="Sync Sigma rules…").click()
        win = pg.locator("#sync-window")
        win.get_by_text("Add a repository…").click()
        win.get_by_role("button", name="Choose a local folder…").click()
        win.get_by_role("textbox", name="Folder in the repository").fill("rules")
        win.get_by_role("button", name="Check for updates").click()
        win.locator(".sync-count.is-new .camp-stat-num", has_text="1").wait_for()
        assert win.locator("input[type=password]").count() == 0       # no token box for a local folder
        win.get_by_role("button", name="Install 1 new or changed rule").click()
        pg.locator("#toast", has_text="Installed 1 rule").wait_for()
        assert "error" not in api.get_sigma("44444444-4444-4444-8444-444444444444")
        assert not errors
