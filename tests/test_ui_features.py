"""The IOCs, Campaigns and Coverage views and the Run / Export actions, end to end in Chromium."""
import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.ui_harness import open_app, open_setting, open_view  # noqa: E402

MD5 = "44d88612fea8a8f36de82e1278abb02f"


def test_ioc_view_builds_queries_and_follows_the_platform(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        open_view(pg, "iocs")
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
        open_setting(pg, "Sigma and YARA rules", "Test a Sigma rule on sample logs…")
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
        open_view(pg, "campaigns")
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
        open_view(pg, "coverage")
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
        open_setting(pg, "Sigma and YARA rules", "Update Sigma rules from SigmaHQ or Git…")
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


def _pick(pg, platform_label, tid):
    pg.click("#platform-button")
    pg.get_by_role("option", name=platform_label).first.click()
    pg.fill("#search", tid)
    pg.locator("#techniques .technique[data-id='%s']:visible" % tid).first.click()
    pg.locator("#detail .card .run-button, #detail .card .export-button").first.wait_for()


def test_run_hunt_on_splunk_keeps_copy_and_never_shows_token(tmp_path):
    import json as _json
    from tests.test_siem_live import Fake
    lines = _json.dumps({"preview": False, "result": {"_time": "2026-12-09", "host": "WS-17", "Image": "powershell.exe"}})
    fake = Fake({("GET", "/services/server/info"): {}, ("POST", "/services/search/jobs/export"): lines,
                 ("POST", "/services/saved/searches"): {"entry": [{"name": "x"}]}})
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        api._live_opener = fake
        _pick(pg, "Splunk", "T1047")
        card = pg.locator("#detail .card").filter(has=pg.locator(".run-button")).first
        assert card.locator(".copy-button").count() == 1          # Copy stays next to Run and Export
        card.locator(".run-button").click()
        pg.wait_for_selector("#live-window[open]")
        pg.fill("#live-window input[type=password]", "SECRET-TOKEN-123")
        pg.fill("#live-window .field[data-key=url] input", "https://splunk.example:8089")
        pg.locator("#live-window .button-primary", has_text="Connect").click()
        pg.wait_for_selector("#live-window .live-table td")
        text = pg.locator("#live-window").inner_text()
        assert "1 hit" in text and "WS-17" in text and "Connected to https://splunk.example:8089" in text
        assert pg.locator("#live-window input[type=password]").count() == 0
        assert "SECRET-TOKEN-123" not in pg.content()
        pg.screenshot(path=str(tmp_path / "run.png"))
        pg.locator("#live-window .modal-foot .button", has_text="Close").click()

        card.locator(".export-button").click()
        pg.wait_for_selector("#live-window[open]")
        pg.locator("#live-window .rf-seg-item", has_text="Alert").click()
        pg.locator("#live-window .button-primary", has_text="Review what will be created").click()
        pg.wait_for_selector("#live-window .live-confirm")
        assert "Nothing has been written yet" in pg.locator("#live-window .live-confirm").inner_text()
        assert "Disabled" in pg.locator("#live-window .live-summary").inner_text()
        assert not [c for c in fake.calls if "saved/searches" in c.full_url]   # nothing created before confirming
        pg.screenshot(path=str(tmp_path / "export.png"))
        pg.locator("#live-window .live-create").click()
        pg.wait_for_selector("#live-window .live-created")
        assert len([c for c in fake.calls if "saved/searches" in c.full_url]) == 1
        assert not errors


def test_detection_gaps_from_pasted_list(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        pg.click("#platform-button")
        pg.get_by_role("option", name="Splunk").first.click()
        open_view(pg, "coverage")
        pg.get_by_role("radio", name="Detection gaps").click()
        pg.fill("#coverage-view .gap-paste", "WMI exec alert, T1047\nPowerShell, T1059.001")
        pg.get_by_role("button", name="Use pasted list").click()
        pg.locator("#coverage-view .gap-cell").first.wait_for()
        assert pg.locator("#coverage-view .gap-cell.gap-covered").count() == 2
        assert pg.locator("#coverage-view .gap-cell.gap-gap").count() > 10
        assert "2 detections read" in pg.locator("#coverage-view .cov-summary").inner_text()
        pg.locator("#coverage-view .gap-cell.gap-covered", has_text="T1047").click()
        assert pg.locator("#techniques-view").is_visible()
        assert not errors


def test_hunt_plan_builds_hypothesis_and_ordered_queries(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        open_view(pg, "plans")
        pg.fill("#plans-view .hyp-techs", "T1047")
        pg.get_by_role("button", name="Build hunt plan").click()
        pg.locator("#plans-view .hyp-step .card").first.wait_for()
        assert "T1047" in pg.locator("#plans-view .hyp-statement").input_value()
        assert pg.locator("#plans-view .hyp-table tbody tr").count() >= 1
        assert pg.locator("#plans-view .hyp-step .card .copy-button").count() >= 1
        assert pg.locator("#plans-view .hyp-step-num").first.inner_text() == "1"
        assert not errors


def test_share_hunt_pack_export_then_import(tmp_path):
    from artemis import campaigns as campmod
    out = tmp_path / "team.artemis-pack.yaml"
    with open_app(sync_api, tmp_path, dialog=lambda kind, name="": str(out)) as (pg, api, data, errors):
        campmod.save(data, {"name": "APT pack test", "techniques": ["T1047"]})
        open_setting(pg, "Import, export and share hunts", "Share a hunt pack with your team…")
        win = pg.locator("#pack-window")
        win.locator(".pack-item").first.wait_for()
        assert win.locator(".pack-item", has_text="APT pack test").count() == 1
        win.get_by_label("Pack name").fill("Team pack")
        win.get_by_role("button", name="Save pack").click()
        pg.wait_for_function("document.getElementById('toast') && /Saved a hunt pack/.test(document.getElementById('toast').textContent)")
        assert "Team pack" in out.read_text(encoding="utf-8")
        win.get_by_role("radio", name="Import a pack").click()
        win.get_by_role("button", name="Open pack file").click()
        win.locator(".pack-dup").first.wait_for()
        assert win.locator(".pack-name").inner_text() == "Team pack"
        win.get_by_label("Keep both").check()
        win.get_by_role("button", name="Install 1 item").click()
        win.locator(".pack-done").wait_for()
        assert "Installed 1 item" in win.locator(".pack-done").inner_text()
        assert len(campmod.list_all(data)[0]) == 2
        assert not errors


def test_save_hits_to_a_case_tag_them_and_keep_a_timeline(tmp_path):
    import json as _json
    from tests.test_siem_live import Fake
    rows = "\n".join(_json.dumps({"preview": False, "result": {"_time": "2026-12-09", "host": h, "Image": "wmic.exe"}})
                     for h in ("WS-17", "SRV-02"))
    fake = Fake({("GET", "/services/server/info"): {}, ("POST", "/services/search/jobs/export"): rows})
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        api._live_opener = fake
        _pick(pg, "Splunk", "T1047")
        card = pg.locator("#detail .card").filter(has=pg.locator(".run-button")).first
        card.locator(".run-button").click()
        pg.wait_for_selector("#live-window[open]")
        pg.fill("#live-window input[type=password]", "SECRET-TOKEN-123")
        pg.fill("#live-window .field[data-key=url] input", "https://splunk.example:8089")
        pg.locator("#live-window .button-primary", has_text="Connect").click()
        pg.wait_for_selector("#live-window .live-table td")
        pg.get_by_label("Pick row 1 for a case").check()
        pg.locator("#live-window .live-case .button", has_text="Save to case").click()
        pg.get_by_label("New case name").fill("WMI on workstations")
        pg.locator("#live-window .live-case .button-primary", has_text="Save 1 selected row").click()
        pg.wait_for_function("/Saved 1 row to WMI on workstations/.test(document.getElementById('toast').textContent)")
        pg.locator("#live-window .modal-foot .button", has_text="Close").click()

        open_view(pg, "cases")
        pg.locator("#cases-view .case-ev").first.wait_for()
        assert pg.locator("#cases-view .case-ev").count() == 1
        assert "WS-17" in pg.locator("#cases-view .case-ev").inner_text()
        assert pg.locator("#cases-view .case-query .copy-button").count() == 1   # Copy stays on the saved query
        pg.locator("#cases-view .case-ev").get_by_role("radio", name="True positive").click()
        pg.locator("#cases-view .case-ev.is-true_positive").wait_for()
        pg.get_by_label("Note", exact=True).fill("Isolated WS-17")
        pg.locator("#cases-view .button", has_text="Add note").click()
        pg.locator("#cases-view .case-t.is-note").wait_for()
        texts = pg.locator("#cases-view .case-timeline").inner_text()
        assert "Saved 1 hit" in texts and "Marked evidence E1 as true positive" in texts and "Isolated WS-17" in texts
        assert "SECRET-TOKEN-123" not in (data / "my-cases").joinpath(next((data / "my-cases").iterdir()).name).read_text()
        pg.get_by_label("Analyst", exact=True).fill("Mohamed Ehab")
        pg.get_by_label("Analyst", exact=True).press("Tab")
        pg.wait_for_function("/by Mohamed Ehab/.test(document.querySelector('#cases-view .camp-sub').textContent)")
        assert api.case_list()["cases"] and api.case_get(api.case_list()["cases"][0]["id"])["case"]["analyst"] == "Mohamed Ehab"
        assert not errors


def test_settings_menu_groups_related_features(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        pg.click("#settings-button")
        groups = pg.locator("#settings-menu .popover-item.has-sub")
        assert groups.all_inner_texts()[0].startswith("Import, export and share hunts")
        assert [t.split("\n")[0] for t in groups.all_inner_texts()] == [
            "Import, export and share hunts", "SIEM and EDR connections", "Sigma and YARA rules", "Threat intel feeds",
            "Team, Git and customer reports", "AI assistant (optional)", "Appearance"]
        pg.keyboard.press("ArrowDown")  # focus moves within the menu; ArrowRight opens a group, ArrowLeft goes back
        pg.get_by_role("menuitem", name="SIEM and EDR connections").focus()
        pg.keyboard.press("ArrowRight")
        pg.get_by_role("menuitem", name="Run and export hunts on live platforms…").wait_for()
        assert pg.evaluate("document.activeElement.textContent").startswith("Map SIEM fields")
        pg.keyboard.press("ArrowLeft")
        pg.get_by_role("menuitem", name="Sigma and YARA rules").wait_for()
        assert pg.evaluate("document.activeElement.textContent").startswith("SIEM and EDR connections")
        pg.get_by_role("menuitem", name="Import, export and share hunts").click()
        pg.get_by_role("menuitem", name="Import hunts from a file…").click()
        pg.get_by_role("menuitem", name="Keep both").wait_for()
        pg.get_by_role("menuitem", name="Back").click()
        pg.get_by_role("menuitem", name="Export my hunts to a file").wait_for()
        assert not errors


def test_sync_yara_forge_rules(tmp_path, monkeypatch):
    from artemis import yara_sync
    from tests.test_yara_sync import R1, R2, make_zip
    monkeypatch.setattr(yara_sync, "download", lambda url, headers, opener=None, max_bytes=0:
                        make_zip({"packages/core/yara-rules-core.yar": R1 + "\n" + R2}))
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        open_setting(pg, "Sigma and YARA rules", "Update YARA rules from YARA Forge…")
        win = pg.locator("#yara-sync-window")
        win.get_by_role("radio", name="Extended").wait_for()
        win.get_by_role("button", name="Check for updates").click()
        win.locator(".sync-result").wait_for()
        assert win.locator(".sync-count.is-new .camp-stat-num").inner_text() == "2"
        win.get_by_role("button", name="Install 2 rules").click()
        win.locator(".yara-sync-now", has_text="YARA Forge core, 2 rules").wait_for()
        assert (data / "yara-sync" / "yara_forge_bundle.json").is_file()
        assert not errors


def test_threat_actor_profile_to_hunt_plan_and_group_ib_pull(tmp_path):
    from tests.test_actors import fake
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        api._live_opener = fake()
        pg.click("#platform-button")
        pg.get_by_role("option", name="Splunk").first.click()
        open_view(pg, "actors")
        pg.fill("#actors-view .actor-search", "cozy bear")
        pg.locator("#actors-view .actor-item", has_text="APT29").click()
        pg.locator("#actors-view .camp-name", has_text="APT29").wait_for()
        assert pg.locator("#actors-view .actor-ttp.is-huntable").count() > 5
        pg.locator("#actors-view .button", has_text="Build hunt plan").click()
        pg.locator("#plans-view .hyp-step .card").first.wait_for()
        assert "APT29" in pg.locator("#plans-view .camp-name").inner_text()
        assert pg.locator("#plans-view .hyp-step .card .copy-button").count() >= 1

        open_view(pg, "actors")
        pg.locator("#actors-view .button", has_text="Group-IB Threat Intelligence").click()
        win = pg.locator("#gib-window")
        win.locator(".field[data-key=user] input").fill("me@corp.com")
        win.locator(".field[data-key=key] input").fill("KEY-SECRET-1")
        win.get_by_role("button", name="Connect").click()
        win.get_by_role("button", name="Pull threat actors").click()
        win.locator(".pack-item").first.wait_for()
        assert win.locator(".pack-item").count() == 2 and "also built in" in win.inner_text()
        win.get_by_role("button", name="Save 2 actors").click()
        pg.locator("#actors-view .actor-item", has_text="NewGroup77").wait_for()
        assert "KEY-SECRET-1" not in pg.content()
        assert not errors


def test_each_tab_has_a_usage_line_under_it(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        seen = {}
        for sec in pg.locator("#section-switch .section-tab").all():
            sec.click()
            tabs = [t for t in pg.locator("#view-switch .view-tab").all() if t.is_visible()]
            if sec.inner_text() == "Home":
                assert tabs == [] and pg.locator("#home-view .home-card").count() >= 8
                continue
            assert 1 <= len(tabs) <= 5, sec.inner_text()       # a section shows only its own tabs
            for tab in tabs:
                tab.click()
                assert pg.locator("#view-intro").is_visible()
                name = pg.locator("#view-intro .view-intro-name").inner_text()
                assert name == tab.inner_text()
                desc = pg.locator("#view-intro .view-intro-desc").inner_text()
                assert len(desc) > 30 and desc.endswith(".")
                seen[name] = desc
        pg.click("#help-button")
        assert pg.locator("#docs-view").is_visible() and pg.locator("#view-intro .view-intro-name").inner_text() == "Docs"
        assert len(seen) >= 15 and len(set(seen.values())) == len(seen)
        assert not errors


def test_home_page_find_and_start_setting(tmp_path):
    with open_app(sync_api, tmp_path, start="home") as (pg, api, data, errors):
        assert pg.locator("#home-view").is_visible()
        assert pg.locator("#section-home").get_attribute("aria-selected") == "true"
        pg.locator("#home-view .home-card", has_text="Hunt IOCs").click()
        assert pg.locator("#iocs-view").is_visible()
        assert pg.locator("#section-hunt").get_attribute("aria-selected") == "true"
        pg.keyboard.press("Control+k")
        pg.locator("#tool-window .finder-input").fill("backtest")
        pg.keyboard.press("Enter")
        pg.locator("#vendor-view").wait_for()
        assert pg.locator("#section-detect").get_attribute("aria-selected") == "true"
        pg.click("#section-hunt")                                   # a section reopens its last tab
        assert pg.locator("#iocs-view").is_visible()
        pg.click("#section-home")
        pg.locator("#home-view .home-start input").uncheck()
        import json as _json
        for _ in range(50):
            f = data / "settings.json"
            if f.exists() and _json.loads(f.read_text()).get("start") == "techniques":
                break
            pg.wait_for_timeout(100)
        assert _json.loads((data / "settings.json").read_text())["start"] == "techniques"
        assert not errors


@pytest.mark.parametrize("width", [1000, 800, 640])
def test_header_fits_small_windows(tmp_path, width):
    with open_app(sync_api, tmp_path, viewport=(width, 760)) as (pg, api, data, errors):
        for v in ("techniques", "actors", "cases", "docs"):
            open_view(pg, v)
            res = pg.evaluate("""() => {
              const W = document.documentElement.clientWidth, bad = [];
              for (const e of document.querySelectorAll('.topbar *, .view-intro *')) {
                const b = e.getBoundingClientRect();
                if (b.width && e.offsetParent !== null && (b.right > W + 1 || b.left < -1)) bad.push(e.className || e.tagName);
              }
              const mark = document.querySelector('.wordmark'), pick = document.getElementById('platform-button');
              return {row: document.documentElement.classList.contains('tabs-row'), bad: bad,
                      page: document.documentElement.scrollWidth - W, cut: mark.scrollWidth > mark.clientWidth + 1,
                      pick: pick.getBoundingClientRect().width};
            }""")
            assert (res["row"] or width >= 1000) and res["bad"] == [] and res["page"] <= 0 and not res["cut"] and res["pick"] >= 150, (v, res)
        assert not errors


def test_header_stays_on_one_row_when_it_fits(tmp_path):
    # the header tightens in steps (hdr-1..3) so laptops keep one row; only narrow windows use a second row
    with open_app(sync_api, tmp_path, viewport=(1600, 900)) as (pg, api, data, errors):
        assert not pg.evaluate("document.documentElement.classList.contains('tabs-row')")
        for w in (1366, 1280, 1100):
            pg.set_viewport_size({"width": w, "height": 760})
            pg.wait_for_function("document.documentElement.classList.contains('hdr-1')")
            assert not pg.evaluate("document.documentElement.classList.contains('tabs-row')"), w
        pg.set_viewport_size({"width": 900, "height": 760})
        pg.wait_for_function("document.documentElement.classList.contains('tabs-row')")
        pg.set_viewport_size({"width": 1760, "height": 900})
        pg.wait_for_function("!document.documentElement.classList.contains('tabs-row')")


def test_theme_picker_applies_and_remembers_the_theme(tmp_path):
    with open_app(sync_api, tmp_path) as (pg, api, data, errors):
        assert pg.evaluate("document.documentElement.getAttribute('data-theme')") is None
        bg_dark = pg.evaluate("getComputedStyle(document.body).backgroundColor")
        pg.click("#settings-button")
        pg.get_by_role("menuitem", name="Appearance").click()
        options = pg.locator("#settings-menu [role=menuitemradio]")
        assert options.count() == 6
        assert pg.locator("#settings-menu [role=menuitemradio][aria-checked=true]").inner_text().startswith("Artemis dark")
        pg.locator("#settings-menu [data-theme=light]").click()
        assert pg.evaluate("document.documentElement.getAttribute('data-theme')") == "light"
        assert pg.evaluate("getComputedStyle(document.body).backgroundColor") != bg_dark
        assert pg.locator("#settings-menu [role=menuitemradio][aria-checked=true]").inner_text().startswith("Light")
        import json as _json
        pg.wait_for_timeout(200)
        assert _json.loads((data / "settings.json").read_text())["theme"] == "light"
        pg.locator("#settings-menu [data-theme=terminal]").click()
        assert pg.evaluate("document.documentElement.getAttribute('data-theme')") == "terminal"
        pg.locator("#settings-menu [data-theme=dark]").click()
        assert pg.evaluate("document.documentElement.getAttribute('data-theme')") is None
        assert not errors


def test_docs_video_link_opens_in_the_browser_not_the_app(tmp_path):
    opened = []
    from artemis.app import Api

    class LinkApi(Api):
        def open_link(self, url):
            opened.append(url)
            return {"ok": True}

    with open_app(sync_api, tmp_path, api_factory=LinkApi) as (pg, api, data, errors):
        open_view(pg, "docs")
        pg.locator(".docs-toc-sublink", has_text="Video walkthrough").click()
        start = pg.url
        pg.locator(".docs-body a.doc-ext").first.click()
        pg.wait_for_timeout(200)
        assert opened == ["https://youtu.be/XqqJIdp1LIk"] and pg.url == start
        assert pg.locator(".docs-body img[alt*='video walkthrough']").count() == 1
        assert not errors
