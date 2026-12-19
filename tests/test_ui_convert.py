"""The Convert and Rule library tabs, end to end in Chromium."""
import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.ui_harness import open_app, open_view  # noqa: E402

SPL = 'index=* EventCode=1 CommandLine="*-enc*" NOT ParentImage="*\\\\explorer.exe"'


def test_convert_view_converts_and_refuses(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        pg.keyboard.press("g")
        pg.keyboard.press("v")
        pg.wait_for_selector("#convert-input")
        pg.select_option("#convert-from", "splunk_spl")
        pg.fill("#convert-input", SPL)
        pg.locator("#convert-view .card", has_text="KATA 7.1").wait_for()
        assert "15 of 16 platforms" in pg.locator("#convert-view .section-title").inner_text()
        kata = pg.locator("#convert-view .card", has_text="KATA 7.1").first
        assert "StartupParameters == '*-enc*'" in kata.locator(".query").inner_text()
        assert pg.locator("#convert-view .card .copy-button").count() == 15        # Copy stays on every query
        assert "Process start" in pg.locator("#convert-view .convert-facts").inner_text()
        pg.select_option("#convert-to", "crowdstrike_cql")
        assert pg.locator("#convert-view .card").count() == 1
        # save the converted query to that platform's library
        pg.locator("#convert-view .card button", has_text="Save to CrowdStrike Falcon (CQL) library").click()
        pg.locator("#convert-view .card button", has_text="Saved").wait_for()
        assert api.vlib_list("crowdstrike_cql", "", False)["rules"][0]["converted_from"]["target_id"] == "splunk_spl"
        # what can't be read exactly is refused, with where it stops
        pg.fill("#convert-input", 'CommandLine="*a*b"')
        pg.locator("#convert-view .convert-error").wait_for()
        assert "wildcard in the middle" in pg.locator("#convert-view .convert-error").inner_text()
        assert not errors


def test_convert_detects_the_platform(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        open_view(pg, "convert")
        pg.select_option("#convert-from", "auto")
        pg.fill("#convert-input", 'DeviceProcessEvents | where ProcessCommandLine contains "-enc"')
        pg.locator("#convert-view .convert-facts", has_text="Microsoft Defender XDR").wait_for()
        assert pg.locator("#convert-view .card", has_text="Splunk").count() == 1
        assert not errors


def test_rule_library_add_convert_delete(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        open_view(pg, "vendor")
        pg.locator("#vendor-view .vendor-platform", has_text="Splunk SIEM (SPL)").click()
        pg.locator("#vendor-view .card").first.wait_for()          # built-in queries are listed
        pg.get_by_role("button", name="Add rule").click()
        form = pg.locator("#vendor-view .vendor-editor")
        form.get_by_label("Title").fill("Encoded PowerShell")
        form.get_by_label("Event kind").select_option("process_start")
        form.get_by_label("Query").fill('CommandLine="*-enc*"')
        form.locator(".vendor-check", has_text="Artemis can convert this query").wait_for()
        form.get_by_label("ATT&CK techniques").fill("T1059.001")
        form.get_by_role("button", name="Save rule").click()
        card = pg.locator("#vendor-view .card", has_text="Encoded PowerShell")
        card.wait_for()
        assert "yours" in card.inner_text() and "T1059.001" in card.inner_text()
        card.locator("select").select_option("kata_7_1")
        pg.wait_for_function("document.querySelector('#toast') && document.querySelector('#toast').textContent.includes('Converted 1 rule')")
        assert api.vlib_list("kata_7_1", "", False)["rules"][0]["query"] == "StartupParameters == '*-enc*'"
        card.get_by_role("button", name="Convert", exact=True).click()
        pg.locator("#convert-view .card", has_text="KATA 7.1").wait_for()
        open_view(pg, "vendor")
        card = pg.locator("#vendor-view .card", has_text="Encoded PowerShell")
        card.get_by_role("button", name="Delete").click()
        card.get_by_role("button", name="Delete rule?").click()
        pg.wait_for_function("!document.querySelector('#vendor-view').textContent.includes('Encoded PowerShell')")
        assert not errors
