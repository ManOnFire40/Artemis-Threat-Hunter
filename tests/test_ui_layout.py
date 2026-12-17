"""Layout regression tests: nothing in the sidebar may paint over the detail pane.

Drives a real browser (Playwright + Chromium, dev-only) against the exported HTML page, which is the same
UI the desktop window shows. Skipped when Playwright or its Chromium build is not installed.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parent.parent

# (name, CSS width, CSS height, device scale factor, zoom). 1366x768 at 125 % Windows scaling is 1093x614 CSS px.
VIEWPORTS = [
    ("1366x768@125", 1093, 614, 1.25, None),
    ("1920x1080", 1920, 1080, 1.0, None),
    ("3840x2160", 3840, 2160, 1.0, None),
    ("1024x768", 1024, 768, 1.0, None),
    ("1366x768@125-zoom150", 1093, 614, 1.25, 1.5),
]

LONG_NAME = "Adversary-in-the-Middle credential interception through rogue wireless access points and captive portals"

BIG_NUMBERS_JS = """(longName) => {
  var q = function (s) { return document.querySelector(s); };
  var items = document.querySelectorAll('#summary .summary-extra .summary-item');
  if (!items.length) throw new Error('#summary has no .summary-item: the extras line markup changed');
  q('#summary .summary-nums strong').textContent = '12,345';
  q('#summary .summary-total').textContent = ' / 14,321';
  var words = ['12,345 mine', '11,111 with YARA', '13,999 with Sigma'];
  items.forEach(function (e, i) { e.textContent = words[i % words.length]; });
  document.querySelectorAll('#filters .chip-num').forEach(function (e) { e.textContent = '12,345'; });
  document.querySelectorAll('#techniques .tactic-count').forEach(function (e) { e.textContent = '12,345/14,321'; });
  document.querySelectorAll('#techniques .technique-count').forEach(function (e) { e.textContent = '12345'; });
  document.querySelectorAll('#techniques .technique-name').forEach(function (e) { e.textContent = longName; });
}"""

CHECK_JS = """() => {
  var sb = document.getElementById('techniques-pane').getBoundingClientRect();
  var bad = [];
  document.querySelectorAll('#techniques-pane *').forEach(function (e) {
    var r = e.getBoundingClientRect();
    if (r.width && r.right > sb.right + 0.5) bad.push((e.className || e.tagName) + ' right=' + r.right.toFixed(1));
  });
  // Inner overflow: content wider than its own box. Ellipsis elements clip on purpose (checked separately).
  var inner = [];
  document.querySelectorAll('#filters .chip, #techniques .tactic-head, #techniques .technique, #summary .summary-top')
    .forEach(function (e) {
      if (e.getBoundingClientRect().width && e.scrollWidth > e.clientWidth + 1) inner.push(e.className + ' ' + e.scrollWidth + '>' + e.clientWidth);
    });
  var ell = [];
  document.querySelectorAll('#techniques .technique-name, #techniques .tactic-name').forEach(function (e) {
    var c = getComputedStyle(e);
    if (c.textOverflow !== 'ellipsis' || c.overflow !== 'hidden' || c.whiteSpace !== 'nowrap') ell.push(e.className);
  });
  var sum = document.getElementById('summary').getBoundingClientRect();
  var head = document.querySelector('#detail .detail-head, #detail h1, #detail h2');
  var hit = false;
  if (head && !document.documentElement.classList.contains('narrow')) {
    var h = head.getBoundingClientRect();
    hit = h.width > 0 && sum.left < h.right && sum.right > h.left && sum.top < h.bottom && sum.bottom > h.top;
  }
  return { bad: bad.slice(0, 5), inner: inner.slice(0, 5), ell: ell.slice(0, 3), hit: hit, hasHead: !!head,
           sidebarRight: sb.right, summaryRight: sum.right,
           docScroll: document.documentElement.scrollWidth - document.documentElement.clientWidth };
}"""


def _failed(res, narrow):
    return (res["bad"] or res["inner"] or res["ell"] or res["hit"] or res["docScroll"] > 0
            or not (res["hasHead"] or narrow))


@pytest.fixture(scope="module")
def exported_page(tmp_path_factory):
    base = tmp_path_factory.mktemp("layout")
    out = base / "artemis.html"
    env = {**__import__("os").environ, "ARTEMIS_DATA_DIR": str(base / "data")}
    from artemis.app import Api
    crlf = ("title: CRLF own rule\r\nid: 11111111-2222-3333-4444-666666666666\r\nstatus: test\r\n"
            "logsource:\r\n  category: process_creation\r\n  product: windows\r\ndetection:\r\n  sel:\r\n"
            "    CommandLine|contains: 'ntdsutil'\r\n  condition: sel\r\nlevel: high\r\n")
    (base / "data").mkdir(exist_ok=True)
    assert Api(data_dir=str(base / "data")).save_sigma(crlf, ["T1003.002"])  # byte-exact CRLF own rule
    subprocess.run([sys.executable, "-m", "artemis", "--export-html", str(out)], cwd=ROOT, env=env, check=True,
                   capture_output=True)
    return out


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # browser binary missing
            pytest.skip("Chromium for Playwright is not installed: %s" % exc)
        yield b
        b.close()


def _choose_view(page, view):
    """Pick a Rules view (sigma | yara) the way the analyst does: open the platform menu, click the entry."""
    page.click("#platform-button")
    page.click("#platform-opt-view-" + view)
    page.wait_for_selector("#summary .summary-line", state="attached")   # hidden in the closed drawer below 1100 px


def _platform_ids(page):
    return page.evaluate("() => Array.prototype.map.call(document.getElementById('version').options,"
                         " function (o) { return o.value; })")


def _open_page(browser, exported_page, w, h, dsf, zoom):
    ctx = browser.new_context(viewport={"width": w, "height": h}, device_scale_factor=dsf)
    if zoom:
        ctx.add_init_script("window.localStorage.setItem('artemis.zoom', '%s')" % zoom)
    page = ctx.new_page()
    page.goto(exported_page.as_uri())
    page.wait_for_selector("#summary .summary-line")
    return ctx, page


@pytest.mark.parametrize("name,w,h,dsf,zoom", VIEWPORTS, ids=[v[0] for v in VIEWPORTS])
@pytest.mark.parametrize("big", [False, True], ids=["counts", "counts-10k"])
def test_sidebar_never_overflows_into_detail(browser, exported_page, name, w, h, dsf, zoom, big):
    ctx, page = _open_page(browser, exported_page, w, h, dsf, zoom)
    try:
        ids = _platform_ids(page)
        assert any("8.0" in page.evaluate("(id) => document.querySelector('#version option[value=\"' + id + '\"]').text", i)
                   for i in ids), "KEDR Expert 8.0 must be in the platform list"
        failures = []
        for pid in ids:
            page.evaluate("(id) => { var s = document.getElementById('version'); s.value = id;"
                          " s.dispatchEvent(new Event('change')); }", pid)
            page.wait_for_selector("#summary .summary-line", state="attached")   # hidden in a closed drawer
            if page.evaluate("() => document.documentElement.classList.contains('narrow')"):
                if not page.evaluate("() => document.documentElement.classList.contains('drawer-open')"):
                    page.click("#drawer-button")
            if big:
                page.evaluate(BIG_NUMBERS_JS, LONG_NAME)
            res = page.evaluate(CHECK_JS)
            if _failed(res, page.evaluate("() => document.documentElement.classList.contains('narrow')")):
                failures.append((pid, res))
        for view in ("sigma", "yara"):                      # the platform menu's two Rules views
            if page.evaluate("() => document.documentElement.classList.contains('drawer-open')"):
                page.keyboard.press("Escape")
            _choose_view(page, view)
            assert page.evaluate("() => document.documentElement.dataset.ruleView") == view
            if page.evaluate("() => document.documentElement.classList.contains('narrow')"):
                if not page.evaluate("() => document.documentElement.classList.contains('drawer-open')"):
                    page.click("#drawer-button")
            if big:
                page.evaluate(BIG_NUMBERS_JS, LONG_NAME)
            res = page.evaluate(CHECK_JS)
            if _failed(res, page.evaluate("() => document.documentElement.classList.contains('narrow')")):
                failures.append((view, res))
        assert not failures, failures
    finally:
        ctx.close()


@pytest.mark.parametrize("name,w,h,dsf,zoom", VIEWPORTS, ids=[v[0] for v in VIEWPORTS])
def test_summary_keeps_the_parenthetical_on_one_line(browser, exported_page, name, w, h, dsf, zoom):
    ctx, page = _open_page(browser, exported_page, w, h, dsf, zoom)
    try:
        page.evaluate("() => { var s = document.getElementById('version'); s.value = 'kedr_8_0';"
                      " s.dispatchEvent(new Event('change')); }")
        page.wait_for_selector("#summary .summary-paren", state="attached")
        assert page.text_content("#summary .summary-target") == "KEDR Expert 8.0 (on-prem)"
        assert page.text_content("#summary .summary-paren") == "(on-prem)"
        lines = page.evaluate("() => document.querySelector('#summary .summary-paren').getClientRects().length")
        assert lines == 1                                   # one box: it never wraps across lines
    finally:
        ctx.close()


# ---------------------------------------------------------------- Sigma and YARA views (platform menu > Rules)

STATE_JS = """() => ({
  button: document.getElementById('platform-name').textContent,
  badge: document.getElementById('platform-lang').textContent,
  pill: !document.getElementById('status').hidden,
  version: document.getElementById('version').value,
  chips: Array.prototype.map.call(document.querySelectorAll('#filters .chip-label'), function (e) { return e.textContent; }),
  line: document.querySelector('#summary .summary-line').textContent,
  queries: !!document.querySelector('#detail .cards-head, #detail .empty-panel, #detail .detail-body > .cards'),
  yara: !!document.querySelector('#detail .yara-section:not(.sigma-section)'),
  sigma: !!document.querySelector('#detail .sigma-section'),
  addHunt: !!document.querySelector('#detail .add-hunt'),
  addRule: !!document.querySelector('#detail .add-sigma, #detail .add-yara'),
  selected: Array.prototype.map.call(document.querySelectorAll('#platform-menu [aria-selected=true]'), function (e) { return e.id; })
})"""

MENU_JS = """() => Array.prototype.map.call(document.querySelectorAll('#platform-menu .menu-group'), function (g) {
  return { label: g.querySelector('.menu-group-label').textContent,
           items: Array.prototype.map.call(g.querySelectorAll('[role=option]'), function (o) {
             return [o.querySelector('.lang-badge').textContent, o.querySelector('.menu-option-label').textContent,
                     o.querySelector('.menu-option-sub').textContent]; }) };
})"""


def _select_technique(page, tid):
    page.click('#techniques .technique[data-id="%s"]' % tid)
    page.wait_for_function("(id) => document.querySelector('#detail .detail-id') &&"
                           " document.querySelector('#detail .detail-id').textContent === id", arg=tid)


def _pick_platform(page, vid):
    page.click("#platform-button")
    page.click("#platform-opt-" + vid)


def _copied(page):
    page.click("#detail .toolbar .button-primary")
    page.wait_for_function("() => document.querySelector('#detail .toolbar .button-primary').classList.contains('is-done')")
    return page.evaluate("() => navigator.clipboard.readText()")


def test_rule_views_on_the_exported_page(browser, exported_page):
    ctx = browser.new_context(viewport={"width": 1920, "height": 1080})
    ctx.grant_permissions(["clipboard-read", "clipboard-write"])
    page = ctx.new_page()
    try:
        page.goto(exported_page.as_uri())
        page.wait_for_selector("#summary .summary-line")
        payload = page.evaluate("() => window.__ARTEMIS_PAYLOAD__")
        n_sigma = sum(1 for t in payload["sigma_coverage"] if payload["sigma_coverage"][t])
        n_yara = sum(1 for t in payload["yara_coverage"] if payload["yara_coverage"][t])
        _pick_platform(page, "splunk_spl")                   # the last real platform is not the default one
        page.click("#platform-button")
        groups = page.evaluate(MENU_JS)
        assert [g["label"] for g in groups] == ["Kaspersky EDR", "SIEM", "EDR / XDR", "Rules"]
        assert groups[3]["items"] == [["SIGMA", "Sigma", "%d techniques with Sigma rules" % n_sigma],
                                      ["YARA", "YARA", "%d techniques with YARA rules" % n_yara]]
        page.click("#platform-opt-view-sigma")
        _select_technique(page, "T1003.002")
        st = page.evaluate(STATE_JS)
        assert st["button"] == "Sigma" and st["badge"] == "SIGMA" and not st["pill"]
        assert st["version"] == "splunk_spl"                 # state.version stays the last real platform
        assert st["chips"] == ["All", "Has Sigma", "SigmaHQ", "Generated", "Mine", "No Sigma"]
        assert "techniques have Sigma rules" in st["line"] and " mine rule" in st["line"]
        assert st["sigma"] and not st["yara"] and not st["queries"]
        assert not st["addHunt"] and not st["addRule"]       # the exported page is read-only
        text = _copied(page)
        rules = page.evaluate("() => window.__ARTEMIS_PAYLOAD__.rules_embedded.sigma.filter(function (r) {"
                              " return (r.resolved_techniques || r.techniques).indexOf('T1003.002') !== -1; })")
        assert len(rules) >= 3 and any("\r\n" in r["text"] for r in rules)
        assert text.count("\n---\n") + text.count("\r\n---\r\n") == len(rules) - 1
        assert all(r["text"] in text for r in rules)         # byte-exact: no trimming, each rule keeps its own EOL
        _choose_view(page, "yara")
        _select_technique(page, "T1003.001")
        st = page.evaluate(STATE_JS)
        assert st["button"] == "YARA" and st["badge"] == "YARA"
        assert st["chips"] == ["All", "Has YARA", "Curated", "YARA Forge", "Mine", "No YARA"]
        assert st["yara"] and not st["sigma"] and not st["queries"]
        text = _copied(page)
        assert text.startswith("// Artemis Threat Hunter — ")
        for r in payload["yara"]["T1003.001"]:
            assert "rule " + r["name"] in text
        page.click("#platform-button")
        assert page.evaluate(STATE_JS)["selected"] == ["platform-opt-view-yara"]
        page.keyboard.press("Escape")
        page.reload()                                        # the view is remembered in this browser
        page.wait_for_selector("#summary .summary-line")
        assert page.evaluate(STATE_JS)["button"] == "YARA"
        _pick_platform(page, "kata_7_1")
        st = page.evaluate(STATE_JS)
        assert st["button"] == "KATA 7.1" and st["pill"] and st["queries"] and st["yara"] and st["sigma"]
        assert st["chips"][1] == "Has queries"
        page.reload()
        page.wait_for_selector("#summary .summary-line")
        assert page.evaluate("() => document.documentElement.dataset.ruleView || ''") == ""
    finally:
        ctx.close()


@pytest.fixture(scope="module")
def desktop(tmp_path_factory):
    """The desktop page with the real Api behind window.pywebview.api (calls go to Python through a binding)."""
    import json
    from artemis.app import Api, load_settings
    from artemis.bundle import build_payload, override_dir, resource_path
    from artemis.exporter import render_html
    base = tmp_path_factory.mktemp("desk")
    data = base / "data"
    data.mkdir()
    (data / "settings.json").write_text('{"start": "techniques"}', encoding="utf-8")   # skip the Home page
    payload, store = build_payload(resource_path("content"), override_dir(), my_dir=data)
    api = Api(dialog=lambda kind, name="": None, store=store, data_dir=data)
    methods = [m for m in dir(api) if not m.startswith("_") and callable(getattr(api, m))]

    def page_html():
        out = base / "artemis.html"
        out.write_text(render_html({**payload, "settings": load_settings(data)}), encoding="utf-8")
        return out

    def call(name, args):
        return json.loads(json.dumps(getattr(api, name)(*args)))

    init = ("window.pywebview = { api: {} };" +
            "".join("window.pywebview.api[%s] = function () { return window.__artemisCall(%s,"
                    " Array.prototype.slice.call(arguments)); };" % (json.dumps(m), json.dumps(m)) for m in methods))
    return {"html": page_html, "call": call, "init": init, "data": data}


def test_rule_views_on_desktop_keep_the_last_real_platform(browser, desktop):
    ctx = browser.new_context(viewport={"width": 1920, "height": 1080})
    ctx.expose_function("__artemisCall", desktop["call"])
    ctx.add_init_script(desktop["init"])
    page = ctx.new_page()
    try:
        page.goto(desktop["html"]().as_uri())
        page.wait_for_selector("#summary .summary-line")
        _pick_platform(page, "qradar_aql")
        _choose_view(page, "sigma")
        _select_technique(page, "T1003.002")
        page.wait_for_selector("#detail .sigma-section .cards")
        st = page.evaluate(STATE_JS)
        assert st["button"] == "Sigma" and st["addHunt"] and st["addRule"]
        # The hunt editor from the Sigma view: the platform tick and the preview use QRadar.
        page.click("#detail .add-hunt")
        assert page.evaluate("() => Array.prototype.map.call(document.querySelectorAll('#editor .pick input:checked'),"
                             " function (c) { return c.dataset.id; })") == ["qradar_aql"]
        page.click("#editor-tab-build")
        assert page.text_content("#editor .preview-target") == "QRadar SIEM (AQL)"
        page.keyboard.press("Escape")
        if page.evaluate("() => document.getElementById('editor').open"):
            page.keyboard.press("Escape")                   # second Esc confirms "Discard your changes?"
        page.wait_for_function("() => !document.getElementById('editor').open")
        # The Rules library's "Converts on" filter names QRadar, not Sigma.
        page.click("#section-detect")
        page.click("#view-rules")
        page.wait_for_selector("#rules-view:not([hidden])")
        page.click("#rules-view [role=tab] >> text=Sigma")
        page.wait_for_function("() => /Converts on /.test(document.getElementById('rules-view').textContent)")
        rv = page.text_content("#rules-view")
        assert "Converts on QRadar SIEM (AQL)" in rv and "Converts on Sigma" not in rv
        page.click("#section-hunt")
        page.click("#view-techniques")
        # Remembered in settings.json through Api.save_setting; the reloaded page opens on Sigma.
        settings = desktop["data"] / "settings.json"
        for _ in range(100):
            if settings.exists() and json.loads(settings.read_text(encoding="utf-8")).get("view") == "sigma":
                break
            time.sleep(0.05)
        assert json.loads(settings.read_text(encoding="utf-8"))["view"] == "sigma"
        page.goto(desktop["html"]().as_uri())
        page.wait_for_selector("#summary .summary-line")
        assert page.evaluate(STATE_JS)["button"] == "Sigma"
        _choose_view(page, "yara")
        _pick_platform(page, "kata_7_1")                     # any platform, even the current one, leaves the view
        st = page.evaluate(STATE_JS)
        assert st["button"] == "KATA 7.1" and st["pill"]
        for _ in range(100):
            if json.loads(settings.read_text(encoding="utf-8")).get("view") == "platform":
                break
            time.sleep(0.05)
        assert json.loads(settings.read_text(encoding="utf-8"))["view"] == "platform"
    finally:
        ctx.close()
