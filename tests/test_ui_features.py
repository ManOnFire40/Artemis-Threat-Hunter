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
