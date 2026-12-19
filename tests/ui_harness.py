"""Shared Playwright harness for the UI tests: the real page in Chromium, its API answered by the real Api."""
import json
import os
from contextlib import contextmanager
from pathlib import Path

from artemis.app import Api
from artemis.bundle import build_payload
from artemis.exporter import render_html

ROOT = Path(__file__).resolve().parent.parent

BRIDGE = """(names) => {
  var api = {};
  names.forEach(function (n) {
    api[n] = function () { return window.__py(n, JSON.stringify(Array.prototype.slice.call(arguments)))
      .then(function (s) { return JSON.parse(s); }); };
  });
  window.pywebview = { api: api };
}"""


@contextmanager
def open_app(sync_api, tmp_path, dialog=None, api_factory=None, viewport=(1400, 900), scale=1, start="techniques"):
    """Yield (page, api, data_dir, errors). Skips the test when no Chromium build is available."""
    import pytest
    data = tmp_path / "data"
    for sub in ("my-hunts", "my-yara", "my-sigma"):
        (data / sub).mkdir(parents=True, exist_ok=True)
    payload, store = build_payload(ROOT / "content", None, my_dir=data)
    api = (api_factory or Api)(store=store, data_dir=data, dialog=dialog or (lambda kind, name="": None))
    html = tmp_path / "artemis.html"
    if start:   # most tests begin on Techniques; Home tests pass start="home"
        payload = {**payload, "settings": {"start": start}}
    html.write_text(render_html(payload), encoding="utf-8")
    names = [n for n in dir(Api) if not n.startswith("_") and callable(getattr(Api, n))]
    with sync_api.sync_playwright() as p:
        try:
            exe = os.environ.get("ARTEMIS_CHROMIUM")
            browser = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()
        except Exception as e:  # pragma: no cover - no browser build
            pytest.skip(f"Chromium not available: {e}")
        pg = browser.new_page(viewport={"width": viewport[0], "height": viewport[1]}, device_scale_factor=scale)
        pg.expose_function("__py", lambda name, args: json.dumps(getattr(api, name)(*json.loads(args))))
        pg.add_init_script(f"({BRIDGE})({json.dumps(names)})")
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(html.as_uri())
        try:
            yield pg, api, data, errors
        finally:
            browser.close()


def open_setting(pg, group: str, item: str):
    """Open the gear menu, then a group, then one of its items (the menu groups related features)."""
    pg.click("#settings-button")
    pg.get_by_role("menuitem", name=group).click()
    pg.get_by_role("menuitem", name=item).click()


def open_view(pg, view: str):
    """Open a view tab: first its section in the header (Hunt, Detect, Intel, Investigate), then the tab."""
    if view == "docs":
        pg.click("#help-button")
        return
    if view == "home":
        pg.click("#section-home")
        return
    section = {"techniques": "hunt", "plans": "hunt", "iocs": "hunt", "campaigns": "hunt", "schedule": "hunt",
               "rules": "detect", "vendor": "detect", "convert": "detect", "coverage": "detect", "simulate": "detect",
               "intel": "intel", "news": "intel", "malware": "intel", "playbooks": "hunt", "actors": "intel", "cases": "investigate"}[view]
    pg.click(f"#section-{section}")
    pg.click(f"#view-{view}")
