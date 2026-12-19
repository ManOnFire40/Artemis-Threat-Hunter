"""UI: Hunt playbooks tab, detection drift alerts, manager dashboard, offline bundle, roles and audit log."""
from pathlib import Path

import pytest

from tests.ui_harness import open_app, open_setting, open_view

sync_api = pytest.importorskip("playwright.sync_api")
SIEM = Path(__file__).parent / "fixtures" / "siem"


def test_playbook_run_records_outcomes_and_keeps_copy(tmp_path):
    saved = {}

    def dialog(kind, name=""):
        saved["path"] = str(tmp_path / (name or "out"))
        return saved["path"]
    with open_app(sync_api, tmp_path, dialog=dialog) as (pg, api, data, errors):
        pg.click("#platform-button")
        pg.get_by_role("option", name="Splunk").first.click()
        open_view(pg, "playbooks")
        view = pg.locator("#playbooks-view")
        view.locator(".camp-item", has_text="Ransomware precursors").click()
        view.locator(".pb-stage").first.wait_for()
        assert view.locator(".pb-stage").count() == 8
        # queries of a stage open inline and keep Copy
        view.locator(".pb-stage").nth(3).get_by_role("button", name="Show the hunt queries").click()
        view.locator(".pb-stage").nth(3).locator(".card").first.wait_for()
        assert view.locator(".pb-stage").nth(3).locator(".copy-button").count() >= 1
        view.get_by_role("button", name="Start a run").click()
        view.locator(".pb-record").first.wait_for()
        view.locator(".pb-stage").nth(3).locator(".pb-note").fill("lsass read by rundll32 on HOST-7")
        view.locator(".pb-stage").nth(3).get_by_role("radio", name="Hits found").click()
        view.locator(".pb-stage.is-hits").wait_for()
        assert "Credential theft" in view.locator(".tool-note.is-warning").first.inner_text()
        view.get_by_role("button", name="Report (Markdown)").click()
        pg.wait_for_function("document.querySelector('.toast') && /saved/.test(document.querySelector('.toast').textContent)")
        assert "HOST-7" in Path(saved["path"]).read_text()
        # your own playbook from a copy of a built-in one
        view.locator(".camp-item", has_text="Persistence sweep").click()
        view.get_by_role("button", name="Copy and edit…").click()
        pg.locator("#tool-window input").first.fill("My persistence sweep")
        pg.locator("#tool-window").get_by_role("button", name="Save playbook").click()
        view.locator(".camp-item", has_text="My persistence sweep").wait_for()
        assert not errors, errors


def test_settings_windows_drift_dashboard_offline_roles(tmp_path):
    saved = {}

    def dialog(kind, name=""):
        if kind == "open_many":
            return [str(SIEM / "splunk_discovery.csv")]
        saved["path"] = str(tmp_path / (name or "out"))
        return saved["path"]
    with open_app(sync_api, tmp_path, dialog=dialog) as (pg, api, data, errors):
        # drift: no environment yet, then with one
        open_setting(pg, "SIEM and EDR connections", "Detection drift alerts…")
        pg.locator("#tool-window", has_text="No SIEM environment yet").wait_for()
        pg.keyboard.press("Escape")
        res = api.siem_import("splunk", [(SIEM / "splunk_discovery.csv").read_text()])
        api.siem_save("Prod", res["inventory"], res["mapping"])
        open_setting(pg, "SIEM and EDR connections", "Detection drift alerts…")
        pg.locator("#tool-window").get_by_role("button", name="Check from exported results…").click()
        pg.locator("#tool-window", has_text="Healthy").wait_for()
        pg.keyboard.press("Escape")
        # dashboard file
        open_setting(pg, "Team, Git and customer reports", "Read-only dashboard for managers…")
        pg.locator("#tool-window").get_by_role("button", name="Save as an HTML file…").click()
        pg.wait_for_function("document.querySelector('.toast') && /Dashboard saved/.test(document.querySelector('.toast').textContent)")
        assert "Threat hunting dashboard" in Path(saved["path"]).read_text()
        pg.locator("#tool-window").get_by_role("button", name="Start the link").click()
        pg.locator("#tool-window .query", has_text="http://127.0.0.1:").wait_for()
        pg.locator("#tool-window").get_by_role("button", name="Stop the link").click()
        pg.locator("#tool-window").get_by_role("button", name="Start the link").wait_for()
        pg.keyboard.press("Escape")
        # offline bundle window lists the parts
        open_setting(pg, "Import, export and share hunts", "Offline bundle for air-gapped SOCs…")
        pg.locator("#tool-window", has_text="Malware analysis reports").wait_for()
        pg.keyboard.press("Escape")
        # roles: turn on, then the audit log shows it
        open_setting(pg, "Team, Git and customer reports", "Analyst roles and audit log…")
        pg.locator("#tool-window").get_by_role("button", name="Turn roles on (you become admin)").click()
        pg.locator("#tool-window").get_by_role("button", name="Turn roles off").wait_for()
        pg.locator("#tool-window", has_text="hash chain intact").wait_for()
        assert api.roles_info()["enabled"] is True
        assert not errors, errors
