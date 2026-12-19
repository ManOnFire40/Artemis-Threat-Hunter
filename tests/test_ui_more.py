"""UI: Scheduled hunts, Attack simulation, Coverage over time, Team / detection-as-code / POC windows, IOC Enrich."""
import json

import pytest

from tests.ui_harness import open_app, open_setting, open_view

sync_api = pytest.importorskip("playwright.sync_api")


class FakeConn:
    def __init__(self, rows):
        self.rows = rows

    def run(self, query, dialect, window, limit):
        return {"columns": ["host", "user"], "rows": [list(r) for r in self.rows], "count": len(self.rows),
                "truncated": False, "label": "Splunk"}


def _splunk(pg):
    pg.click("#platform-button")
    pg.get_by_role("option", name="Splunk").first.click()


def test_schedule_from_a_card_run_and_save_new_rows_to_case(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        _splunk(pg)
        pg.fill("#search", "T1059.001")
        pg.keyboard.press("Enter")
        btn = pg.locator(".query-bar button:has-text('Schedule')").first
        btn.wait_for()
        # Copy stays next to the new buttons
        assert pg.locator(".query-bar").first.locator("button:has-text('Copy')").count() == 1
        btn.click()
        pg.locator("#tool-window button:has-text('Save schedule')").click()
        pg.locator("#schedule-view .sch-item").first.wait_for()
        assert "not connected" in pg.locator("#schedule-view .sch-item").first.inner_text()
        saved = json.loads((data / "schedules.json").read_text())["hunts"][0]
        assert saved["target_id"] == "splunk_spl" and saved["technique_id"] == "T1059.001"
        api._live["splunk"] = FakeConn([("ws1", "alice"), ("ws2", "bob")])
        pg.locator("#schedule-view button:has-text('Run now')").first.click()
        pg.locator("#schedule-view .sch-line.is-new").wait_for()
        assert "2 new hits" in pg.locator("#schedule-view .sch-line").first.inner_text()
        pg.locator("#schedule-view .sch-line button:has-text('Open')").click()
        pg.locator("#tool-window .live-table").wait_for()
        assert pg.locator("#tool-window .live-table tbody tr").count() == 2
        pg.locator("#tool-window button:has-text('Save new rows to a new case')").click()
        pg.locator("#cases-view").wait_for(state="visible")
        assert len(list((data / "my-cases").glob("*.json"))) == 1
        assert errors == []


def test_attack_simulation_record_and_overview(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        _splunk(pg)
        open_view(pg, "simulate")
        pg.fill("#atomic-technique", "T1003.001")
        pg.keyboard.press("Enter")
        pg.locator("#simulate-view .atm-test").first.wait_for()
        assert pg.locator("#simulate-view .atm-test").count() > 5
        pg.locator("#simulate-view button:has-text('Check my hunt')").first.click()
        api._live["splunk"] = FakeConn([("lab-ws01", "admin")])
        pg.locator("#tool-window button:has-text('Run the hunt now')").click()
        pg.locator("#tool-window .atm-verdict.is-caught").wait_for()
        pg.keyboard.press("Escape")
        pg.locator("#simulate-view .atm-overview .atm-checked li").first.wait_for()
        assert "caught" in pg.locator("#simulate-view .atm-overview").inner_text()
        checks = json.loads((data / "atomic-validations.json").read_text())["validations"]
        assert checks[0]["result"] == "caught" and checks[0]["mode"] == "live" and checks[0]["test_guid"]
        assert errors == []


def test_simulate_button_on_card_opens_the_tab(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        _splunk(pg)
        pg.fill("#search", "T1003.001")
        pg.keyboard.press("Enter")
        pg.locator(".query-bar button:has-text('Simulate')").first.click()
        pg.locator("#simulate-view .atm-test").first.wait_for()
        assert pg.input_value("#atomic-technique") == "T1003.001"
        assert errors == []


def test_coverage_over_time_heatmap(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        open_view(pg, "coverage")
        pg.locator("#coverage-view button[data-mode=history]").click()
        pg.locator("#coverage-view .cot-table").wait_for()
        assert pg.locator("#coverage-view .cot-table thead th").count() == 2   # Tactic + this month
        assert list((data / "coverage-history").glob("*.json"))
        assert pg.locator("#coverage-view button:has-text('Report (PDF)')").count() == 1
        assert errors == []


def test_team_dac_poc_and_enrich_windows(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        group = "Team, Git and customer reports"
        open_setting(pg, group, "Team sharing (shared folder or Git)…")
        pg.locator("#tool-window input[placeholder='Shared folder path']").fill(str(shared))
        pg.locator("#tool-window input[placeholder='Your name, shown in the history']").fill("Ana")
        pg.locator("#tool-window button:has-text('Join the team folder')").click()
        pg.locator("#tool-window button:has-text('Sync now')").wait_for()
        pg.keyboard.press("Escape")
        open_setting(pg, group, "Detection-as-code: export to Git…")
        pg.locator("#tool-window button:has-text('Export and check')").wait_for()
        pg.keyboard.press("Escape")
        open_setting(pg, group, "Customer POC report…")
        pg.locator("#tool-window input[placeholder='Customer name']").fill("Contoso")
        pg.locator("#tool-window button:has-text('Preview')").click()
        pg.locator("#tool-window .poc-preview").wait_for()
        assert "Contoso" in pg.locator("#tool-window .poc-preview").inner_text()
        pg.keyboard.press("Escape")
        open_view(pg, "iocs")
        pg.fill("#ioc-input", "44d88612fea8a8f36de82e1278abb02f")
        pg.locator("#iocs-view button:has-text('Enrich')").click()
        pg.locator("#tool-window input[type=password]").first.wait_for()
        assert pg.locator("#tool-window input[type=password]").count() == 3
        assert errors == []


def test_home_shows_new_cards_and_scheduled_tile(tmp_path):
    with open_app(sync_api, tmp_path, start="home") as (pg, api, data, errors):
        pg.locator(".home-card:has-text('Schedule nightly hunts')").wait_for()
        assert pg.locator(".home-card:has-text('Prove a hunt works')").count() == 1
        assert pg.locator(".home-card:has-text('Build a customer POC report')").count() == 1
        pg.locator(".home-tile:has-text('Scheduled hunts') .home-tile-value:has-text('None yet')").wait_for()
        assert errors == []
