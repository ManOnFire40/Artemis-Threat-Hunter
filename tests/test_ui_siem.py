"""Connect SIEM window, end to end: the real page in Chromium, its API calls answered by the real Api (Python).
Skipped when Playwright or its Chromium build is not installed."""
import json
import os
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from artemis.app import Api  # noqa: E402
from artemis.bundle import build_payload  # noqa: E402
from artemis.exporter import render_html  # noqa: E402
from tests.ui_harness import open_setting, open_view  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "siem"

BRIDGE = """(names) => {
  var api = {};
  names.forEach(function (n) {
    api[n] = function () { return window.__py(n, JSON.stringify(Array.prototype.slice.call(arguments)))
      .then(function (s) { return JSON.parse(s); }); };
  });
  window.pywebview = { api: api };
}"""


@pytest.fixture()
def page(tmp_path):
    data = tmp_path / "data"
    for sub in ("my-hunts", "my-yara", "my-sigma"):
        (data / sub).mkdir(parents=True)
    payload, store = build_payload(ROOT / "content", None, my_dir=data)
    api = Api(store=store, data_dir=data,
              dialog=lambda kind, name="": [str(FIX / "splunk_discovery.csv")] if kind == "open_many" else None)
    html = tmp_path / "artemis.html"
    html.write_text(render_html(payload), encoding="utf-8")
    names = [n for n in dir(Api) if not n.startswith("_") and callable(getattr(Api, n))]
    with sync_api.sync_playwright() as p:
        try:
            exe = os.environ.get("ARTEMIS_CHROMIUM")  # a Chromium build other than Playwright's own
            browser = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()
        except Exception as e:  # pragma: no cover - no browser build
            pytest.skip(f"Chromium not available: {e}")
        pg = browser.new_page(viewport={"width": 1400, "height": 900})
        pg.expose_function("__py", lambda name, args: json.dumps(getattr(api, name)(*json.loads(args))))
        pg.add_init_script(f"({BRIDGE})({json.dumps(names)})")
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(html.as_uri())
        yield pg, data, errors
        browser.close()


def test_import_map_save_and_use(page):
    pg, data, errors = page
    open_setting(pg, "SIEM and EDR connections", "Map SIEM fields and log sources…")
    win = pg.locator("#siem-window")
    win.get_by_role("radio", name="Import an export (offline)").click()
    assert "dc(*) AS *" in win.locator("textarea.siem-code").input_value()
    win.get_by_role("button", name="Choose files…").click()
    win.get_by_text("Review the mapping").wait_for()
    assert win.locator(".siem-row").count() > 20
    win.locator("input[aria-label='host.name']").fill("ComputerName")
    win.get_by_role("button", name="Save environment").click()
    assert "Give this environment a name" in win.locator(".form-error").inner_text()
    win.get_by_role("textbox", name="Name", exact=True).fill("Prod")
    win.get_by_role("button", name="Preview").click()
    assert 'index="win_sysmon"' in win.locator(".siem-section textarea").last.input_value()
    win.get_by_role("button", name="Save environment").click()
    pg.wait_for_selector("#siem-window[open]", state="detached")
    assert pg.locator("#platform-name").inner_text() == "Prod (SPL)"
    saved = (data / "siem-profiles" / "env_prod_splunk_spl.yaml").read_text(encoding="utf-8")
    assert "host.name: ComputerName" in saved
    # Reopen: the saved environment is listed and can be deleted.
    open_setting(pg, "SIEM and EDR connections", "Map SIEM fields and log sources…")
    win.get_by_text("Saved environments").wait_for()
    pg.once("dialog", lambda d: d.accept())
    win.get_by_role("button", name="Delete").click()
    win.get_by_text("Connect your SIEM").wait_for()
    assert not (data / "siem-profiles" / "env_prod_splunk_spl.yaml").exists()
    assert errors == []


def test_live_form_validates_before_calling(page):
    pg, _, errors = page
    open_setting(pg, "SIEM and EDR connections", "Map SIEM fields and log sources…")
    win = pg.locator("#siem-window")
    win.get_by_role("radio", name="Elastic").click()
    win.get_by_role("button", name="Discover").click()
    assert "server address" in win.locator(".form-error").inner_text()
    win.get_by_label("Server", exact=True).fill("https://127.0.0.1:1")
    win.get_by_label("Token", exact=True).fill("k")
    win.get_by_role("button", name="Discover").click()
    pg.wait_for_function("document.querySelector('#siem-window .form-error').textContent.length > 0")
    assert "could not reach" in win.locator(".form-error").inner_text() or "connection" in \
        win.locator(".form-error").inner_text()
    assert win.get_by_label("Token", exact=True).input_value() == "k"
    pg.keyboard.press("Escape")
    pg.wait_for_selector("#siem-window[open]", state="detached")
    assert errors == []


def test_docs_tab(page):
    """The Docs tab: contents built from the sections, search narrows them, screenshots zoom, g d / g t switch."""
    pg, _, errors = page
    open_view(pg, "docs")
    assert pg.locator("#docs-view").is_visible() and pg.locator("#techniques-view").is_hidden()
    toc = pg.locator(".docs-toc-link")
    assert toc.count() == pg.locator(".docs-body section").count() >= 10
    assert pg.locator(".docs-body img").count() >= 10
    assert pg.locator(".docs-body img[src^='data:image/']").count() == pg.locator(".docs-body img").count()
    pg.locator(".docs-toc-link", has_text="Connect SIEM").click()
    pg.wait_for_timeout(100)
    assert pg.locator(".docs-toc-link.is-current").inner_text() == "Connect SIEM"
    pg.keyboard.press("/")
    pg.keyboard.type("sentinelone")
    shown = pg.locator(".docs-body section:not([hidden])").count()
    assert 0 < shown < toc.count()
    pg.fill("#docs-search", "zzzz-nothing")
    assert pg.locator(".docs-empty").is_visible()
    pg.fill("#docs-search", "")
    pg.locator(".docs-body img").first.click()
    assert pg.locator("#docs-zoom[open]").count() == 1
    pg.keyboard.press("Escape")
    assert pg.locator("#docs-zoom[open]").count() == 0
    pg.locator(".docs-scroll").focus()
    pg.keyboard.press("g")
    pg.keyboard.press("t")
    assert pg.locator("#techniques-view").is_visible() and pg.locator("#docs-view").is_hidden()
    pg.keyboard.press("g")
    pg.keyboard.press("d")
    assert pg.locator("#docs-view").is_visible()
    pg.focus("#section-hunt")
    pg.keyboard.press("ArrowRight")
    assert pg.locator("#rules-view").is_visible()   # Detect, the section right of Hunt, opens on Rules
    assert errors == []
