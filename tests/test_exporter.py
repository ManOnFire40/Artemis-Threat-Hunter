import re
import subprocess
import sys

from artemis.exporter import export_html


def test_export_inlines_payload(tmp_path):
    out = tmp_path / "a.html"
    export_html({"app": {"name": "Artemis Threat Hunter"}, "x": "</script>"}, out)
    html = out.read_text(encoding="utf-8")
    assert "Artemis Threat Hunter" in html and "<\\/script>" in html
    assert "<link" not in html and not re.search(r'src="(?!data:)', html)   # fully inlined, offline


def test_cli_export(tmp_path):
    subprocess.run([sys.executable, "-m", "artemis", "--export-html", str(tmp_path/"o.html")], check=True)
    assert (tmp_path/"o.html").stat().st_size > 10_000


def test_app_icon_bundled():
    from pathlib import Path
    from PIL import Image
    ico = Path(__file__).parents[1] / "artemis" / "ui" / "artemis.ico"
    assert (256, 256) in Image.open(ico).info["sizes"]
    bat = (Path(__file__).parents[1] / "build_windows.bat").read_text()
    assert '--icon "artemis\\ui\\artemis.ico"' in bat


def _embedded(path):
    import json
    import re
    html = path.read_text(encoding="utf-8")
    m = re.search(r"window.__ARTEMIS_PAYLOAD__ = (.*?);\n", html)
    return json.loads(m.group(1).replace("<\\/", "</"))


def test_export_curated_only_by_default(tmp_path):
    out = tmp_path / "o.html"
    r = subprocess.run([sys.executable, "-m", "artemis", "--export-html", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    p = _embedded(out)
    assert p["cards"]["kata_7_1"] and p["cards"]["kedr_8_0"]  # KEDR 8.0 cards exported (reasons, no queries yet)
    assert not any(c["query"] for cs in p["cards"]["kedr_8_0"].values() for c in cs)
    assert all(c["source"] == "curated" for per in p["cards"].values() for cs in per.values() for c in cs)


def test_export_with_sigma(tmp_path):
    from pathlib import Path
    from artemis.bundle import build_payload
    from artemis.sigma import import_sigma_folder
    from artemis.versions import load_vocabulary
    content = Path(__file__).resolve().parent.parent / "content"
    report = import_sigma_folder(Path(__file__).parent / "fixtures" / "sigma", content / "sigma_taxonomy.yaml",
                                 load_vocabulary(content)[0])
    payload, store = build_payload(content, sigma=report)
    out = tmp_path / "w.html"
    export_html(payload, out, cards=store.export_cards(curated_only=False))
    cards = _embedded(out)["cards"]
    assert any(c["source"] == "auto" for per in cards.values() for cs in per.values() for c in cs)
    assert all(c["source"] == "curated" for per in store.export_cards(curated_only=True).values()
               for cs in per.values() for c in cs)
    r = subprocess.run([sys.executable, "-m", "artemis", "--export-html", str(tmp_path / "x.html"), "--with-sigma"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_export_ui_has_grouped_platforms_and_banners(tmp_path):
    out = tmp_path / "ui.html"
    export_html({"app": {"name": "Artemis Threat Hunter"}}, out)
    html = out.read_text(encoding="utf-8")
    assert "optgroup" in html and "Kaspersky EDR" in html and '"SIEM"' in html
    assert "Full ATT&CK catalog not bundled — showing techniques that have queries" in html
    assert "SigmaHQ rules not bundled — curated queries only" in html
    assert "Not collected by " in html and "No queries yet" in html
    assert "https://attack.mitre.org/techniques/" in html
    assert "get_cards" in html


def test_export_ui_loads_nothing_external(tmp_path):
    out = tmp_path / "ui.html"
    export_html({"app": {"name": "Artemis Threat Hunter"}}, out)
    html = out.read_text(encoding="utf-8").lower()
    for bad in ('src="http', "src='http", "@import", "url(http", "url('http", 'url("http', "<link"):
        assert bad not in html, bad


def test_export_html_contains_mine_card(tmp_path):
    from artemis import myhunts
    from artemis.bundle import build_payload, resource_path
    d = tmp_path / "data"
    (d / "my-hunts").mkdir(parents=True)
    myhunts.save_hunt(d / "my-hunts", {"technique_id": "T1059.001", "title": "UniqueMineTitle9", "mode": "raw",
                                       "raw_queries": {"splunk_spl": "index=zzq"}})
    payload, store = build_payload(resource_path("content"), my_dir=d)
    out = tmp_path / "o.html"
    export_html(payload, out, cards=store.export_cards(curated_only=True))
    html = out.read_text(encoding="utf-8")
    assert "UniqueMineTitle9" in html and "index=zzq" in html


# ---------------------------------------------------------------- Task 5: editor, mine cards, YARA section

def _ui_html(tmp_path):
    out = tmp_path / "ui5.html"
    export_html({"app": {"name": "Artemis Threat Hunter"}}, out)
    return out.read_text(encoding="utf-8")


def test_export_ui_has_hunt_editor_and_mine_pill(tmp_path):
    html = _ui_html(tmp_path)
    for text in ("Add hunt", "Paste query", "Build once", "Add condition", "Exclusions",
                 "Your query — not checked by Artemis", "pill-mine", "preview_hunt", "save_hunt", "get_hunt"):
        assert text in html, text


def test_export_ui_has_yara_section(tmp_path):
    html = _ui_html(tmp_path)
    for text in ("YARA", "Add YARA", "pill-yara-curated", "pill-yara-forge", "pill-yara-mine",
                 "Run with: KATA YARA scan task · yara CLI · Velociraptor · THOR",
                 "YARA doesn't apply: this technique leaves no file or memory artifact to match",
                 "No YARA rules yet", "Has YARA", "Export my hunts to a file", "Import hunts from a file\\u2026", "Open data folder",
                 "Import, export and share hunts", "SIEM and EDR connections", "Sigma and YARA rules"):
        assert text in html, text


def test_export_embeds_yara_rules(tmp_path):
    from artemis.bundle import build_payload, resource_path
    payload, store = build_payload(resource_path("content"))
    out = tmp_path / "y.html"
    export_html(payload, out, cards=store.export_cards(curated_only=True), yara=store.export_yara())
    yara = _embedded(out)["yara"]
    assert yara and all(r["text"] and r["source"] for rules in yara.values() for r in rules)
    assert "Artemis_Lsass_Minidump_File" in {r["name"] for r in yara["T1003.001"]}


def test_cli_export_embeds_yara(tmp_path):
    out = tmp_path / "c.html"
    r = subprocess.run([sys.executable, "-m", "artemis", "--export-html", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert _embedded(out)["yara"]["T1003.001"]


def test_payload_carries_vocabulary():
    from artemis.bundle import build_payload, resource_path
    payload, _ = build_payload(resource_path("content"))
    voc = payload["vocabulary"]
    assert "process.command_line" in voc["fields"] and "process_start" in voc["event_kinds"]
    assert voc["fields"] == sorted(voc["fields"])


# ---- shared export: no local path, no YARA Forge text unless asked (final review item 1)

def _forge_bundle(tmp_path):
    import json
    from pathlib import Path
    from artemis.yara import build_yara_bundle
    root = Path(__file__).resolve().parent.parent
    fx = root / "tests" / "fixtures" / "yara"
    b = build_yara_bundle([fx / "mapped.yar", fx / "forge.yar"], root / "content" / "yara_attack_map.yaml",
                          None, "DRL-1.1")
    bp = tmp_path / "yara_bundle.json"
    bp.write_text(json.dumps(b), encoding="utf-8")
    return bp


def test_export_html_never_embeds_data_dir(tmp_path):
    secret = str(tmp_path / "Users" / "analyst-secret" / "ArtemisThreatHunter")
    out = tmp_path / "p.html"
    export_html({"app": {"name": "Artemis Threat Hunter", "data_dir": secret}}, out)
    html = out.read_text(encoding="utf-8")
    leaked = "analyst-secret" in html   # bool first: a failing `in` on 3 MB of html makes a huge diff
    assert not leaked and "data_dir" not in _embedded(out)["app"]


def test_store_export_yara_drops_forge_unless_asked(tmp_path):
    from artemis.bundle import build_payload, resource_path
    _, store = build_payload(resource_path("content"), yara_bundle_path=_forge_bundle(tmp_path))
    with_forge = store.export_yara(include_forge=True)
    assert any(r["source"] == "yara-forge" for rs in with_forge.values() for r in rs)
    default = store.export_yara()
    assert default and all(r["source"] != "yara-forge" for rs in default.values() for r in rs)
    assert all(default.values())   # techniques left with no rule are dropped


def _cli_export(tmp_path, monkeypatch, *flags):
    import artemis.bundle as bundle
    from artemis.__main__ import main
    from artemis.myhunts import save_hunt, save_yara
    data = tmp_path / "artemis-data"
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(data))
    save_hunt(data / "my-hunts", {"technique_id": "T1059.001", "title": "Mine raw", "mode": "raw",
                                  "raw_queries": {"kata_7_1": "a = 'b'"}})
    save_yara(data / "my-yara", "T1059.001", 'rule Mine_Export_Rule { strings: $a = "zq-marker" condition: $a }')
    bp = _forge_bundle(tmp_path)
    real = bundle.build_payload
    monkeypatch.setattr(bundle, "build_payload", lambda *a, **k: real(*a, yara_bundle_path=bp, **k))
    out = tmp_path / "cli.html"
    assert main(["--export-html", str(out), *flags]) == 0
    return out, data


def test_cli_export_default_has_mine_but_no_forge_or_path(tmp_path, monkeypatch):
    out, data = _cli_export(tmp_path, monkeypatch)
    html = out.read_text(encoding="utf-8")
    p = _embedded(out)
    leaked = str(data) in html or "artemis-data" in html
    assert not leaked
    srcs = {r["source"] for rs in p["yara"].values() for r in rs}
    assert "yara-forge" not in srcs and "mine" in srcs
    assert any(c["source"] == "mine" for c in p["cards"]["kata_7_1"]["T1059.001"])
    assert p["yara_coverage"] == {t: len(rs) for t, rs in p["yara"].items()}
    assert p["yara_bundle"] is None


def test_cli_export_with_yara_forge_flag(tmp_path, monkeypatch):
    out, _ = _cli_export(tmp_path, monkeypatch, "--with-yara-forge")
    p = _embedded(out)
    assert any(r["source"] == "yara-forge" for rs in p["yara"].values() for r in rs)
    assert p["yara_coverage"] == {t: len(rs) for t, rs in p["yara"].items()}
    assert p["yara_bundle"] is not None


# ---------------------------------------------------------------- Task 4: rules embedded, Sigma export flags

MINE_SIGMA_X = """title: Exported Mine Sigma
id: cccccccc-0000-4000-8000-000000000003
tags: [attack.t1059.001]
logsource: {category: process_creation, product: windows}
detection:
    selection:
        CommandLine|contains: 'export-sigma-marker'
    condition: selection
"""


def _cli_export_sigma(tmp_path, monkeypatch, *flags):
    import json
    from pathlib import Path
    import artemis.bundle as bundle
    from artemis.__main__ import main
    from artemis.mysigma import save_sigma
    from artemis.sigma_bundle import build_bundle
    from artemis.versions import load_vocabulary
    root = Path(__file__).resolve().parent.parent
    content = root / "content"
    data = tmp_path / "artemis-data"
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(data))
    save_sigma(data / "my-sigma", MINE_SIGMA_X, None)
    b = build_bundle([root / "tests" / "fixtures" / "sigma"], content / "sigma_taxonomy.yaml",
                     load_vocabulary(content)[0], None)
    bp = tmp_path / "sigma_bundle.json"
    bp.write_text(json.dumps(b), encoding="utf-8")
    real = bundle.build_payload

    def fake(*a, bundle_path=None, **k):  # the CLI passes a missing path without --with-sigma
        return real(*a, bundle_path=bp if bundle_path is None else bundle_path, **k)
    monkeypatch.setattr(bundle, "build_payload", fake)
    out = tmp_path / "s.html"
    assert main(["--export-html", str(out), *flags]) == 0
    return _embedded(out), b


def _counts_match(p):
    from artemis.store import rules_counts, sigma_summary
    emb = p["rules_embedded"]
    assert p["rules_counts"] == rules_counts(emb)
    cov, empty = sigma_summary(emb["sigma"], p["techniques"], p["sigma_not_applicable"])
    assert p["sigma_coverage"] == cov and p["sigma_empty"] == empty
    assert {r["source"] for r in emb["yara"]} >= {"curated"} and "yara-forge" not in {r["source"] for r in emb["yara"]}


def test_cli_export_sigma_default_has_no_sigmahq_rows(tmp_path, monkeypatch):
    p, _ = _cli_export_sigma(tmp_path, monkeypatch)
    srcs = {r["source"] for r in p["rules_embedded"]["sigma"]}
    assert srcs == {"generated", "mine"}
    mine = next(r for r in p["rules_embedded"]["sigma"] if r["source"] == "mine")
    assert mine["text"] == MINE_SIGMA_X and mine["text_included"] is True and mine["conversion"]
    assert "sigmahq" not in p["rules_counts"]["sigma"]
    assert any(c.get("note") == 'From your Sigma rule "Exported Mine Sigma"'
               for c in p["cards"]["splunk_spl"]["T1059.001"])
    _counts_match(p)
    assert "data_dir" not in p["app"]


def test_cli_export_with_sigma_has_metadata_without_text(tmp_path, monkeypatch):
    p, b = _cli_export_sigma(tmp_path, monkeypatch, "--with-sigma")
    hq = [r for r in p["rules_embedded"]["sigma"] if r["source"] == "sigmahq"]
    assert len(hq) == len(b["rules"]) and all(r["text"] is None and r["text_included"] is False for r in hq)
    assert all(r["title"] and r["conversion"] for r in hq)
    assert p["rules_counts"]["sigma"]["sigmahq"] == len(hq)
    _counts_match(p)


def test_cli_export_with_sigmahq_text(tmp_path, monkeypatch):
    p, b = _cli_export_sigma(tmp_path, monkeypatch, "--with-sigmahq-text")
    hq = [r for r in p["rules_embedded"]["sigma"] if r["source"] == "sigmahq"]
    texts = {r["rule_id"]: r["text"] for r in b["rules"]}
    assert hq and all(r["text"] == texts[r["rule_id"]] and r["text_included"] for r in hq)
    assert any(c["source"] == "auto" for cs in p["cards"]["kata_7_1"].values() for c in cs)  # implies --with-sigma
    _counts_match(p)


def test_export_html_recounts_from_embedded_rules(tmp_path):
    from artemis.bundle import build_payload, resource_path
    payload, store = build_payload(resource_path("content"))
    rules = store.export_rules()
    rules["sigma"] = rules["sigma"][:3]
    out = tmp_path / "r.html"
    export_html(payload, out, rules=rules)
    p = _embedded(out)
    assert p["rules_counts"]["sigma"] == {"generated": 3}
    assert sum(p["sigma_coverage"].values()) == 3
    _counts_match(p)


def test_export_html_has_zoom_control(tmp_path):
    from artemis.bundle import build_payload, resource_path
    payload, _ = build_payload(resource_path("content"), None)
    out = tmp_path / "z.html"
    export_html(payload, out)
    html = out.read_text(encoding="utf-8")
    assert 'id="settings-button"' in html and 'id="drawer-button"' in html
    assert "--zoom" in html and "--fs-m" in html and "--row-h" in html
    assert "artemis.zoom" in html          # per-browser zoom key in localStorage
    assert ".narrow .sidebar" in html and ".stack .build-grid" in html   # zoom-aware breakpoints
    assert "Zoom" in html
    # The desktop data folder never reaches a shared page through settings.
    assert '"settings"' not in html.split("window.__ARTEMIS_PAYLOAD__ =", 1)[1].split("</script>", 1)[0]


# ---------------------------------------------------------------- Task 7: Sigma section, Add Sigma, chips

def test_export_ui_has_sigma_section_and_editor(tmp_path):
    html = _ui_html(tmp_path)
    for text in ("Add Sigma", "Edit Sigma", "Has Sigma", " with Sigma", "pill-sigma-sigmahq", "pill-sigma-generated",
                 "pill-sigma-mine", "Download .yml", "Rule text not included in this export",
                 "Pick at least one technique", "Replace", "Keep both", "sigma-strip",
                 "get_technique_sigma", "save_sigma", "preview_sigma", "delete_sigma", "get_sigma",
                 "rules_embedded", "sigma_empty", "sigma_reasons", "Preview a Sigma folder (this session only)"):
        assert text in html, text
    assert "Import Sigma folder" not in html          # the session import was renamed
    assert 'id="sigma-editor"' in html


# ---------------------------------------------------------------- Task 8: Rules library view

def test_export_ui_has_rules_view(tmp_path):
    html = _ui_html(tmp_path)
    for text in ('id="view-switch"', 'id="rules-view"', "Techniques", "Rules", "Add YARA", "Add Sigma",
                 "Select all", " selected", "Clear", "Open technique", "Converts on ", "Compiled",
                 "Rule text not included in this export", "list_rules", "get_rule", "download_rules",
                 "save_yara_multi", "rules_embedded", "LICENSES.txt", "artemis-sigma-rules.zip",
                 "artemis-yara-rules.yar", "No rules match", ".narrow .rules-detail", "--rule-row-h"):
        assert text in html, text


def test_export_ui_zip_writer_is_stored_only(tmp_path):
    html = _ui_html(tmp_path)
    # A stored-only (method 0) zip writer with CRC-32, local headers and a central directory; no library.
    for text in ("0x04034b50", "0x02014b50", "0x06054b50", "0xEDB88320"):
        assert text in html, text
    code = re.sub(r"data:[a-z/+.-]+;base64,[A-Za-z0-9+/=]+", "", html)  # base64 images can spell anything
    assert "JSZip" not in code and "pako" not in code


def test_cli_export_rules_rows_have_unique_keys(tmp_path, monkeypatch):
    p, _ = _cli_export_sigma(tmp_path, monkeypatch, "--with-sigma")
    for kind in ("yara", "sigma"):
        keys = [r["key"] for r in p["rules_embedded"][kind]]
        assert keys and len(keys) == len(set(keys)), kind      # the Rules view keys rows and selection on it
    for r in p["rules_embedded"]["sigma"]:
        assert isinstance(r["conversion"], dict) and len(r["conversion"]) == len(p["versions"])
        assert r["text_included"] == isinstance(r["text"], str)


def test_export_ui_has_bulk_import_window(tmp_path):
    html = _ui_html(tmp_path)
    for text in ('id="import-window"', "Bulk import hunts and rules\\u2026", "Spreadsheet", "Folder", "Paste many", "Artemis files",
                 "Download template", "bulk_parse", "bulk_apply", "bulk_progress", "save_template",
                 "import-report.txt", "Save report", "This can take a while for large imports",
                 "Keep both", "Replace", "Skip", "Apply to all duplicates", "Assign technique",
                 "### T1059.001 | splunk_spl | Encoded PowerShell", "### T1059.001 | sigma", "### T1059.001 | yara",
                 "technique_id", "false_positives", ".import-row"):
        assert text in html, text
    # Cell text goes in through textContent only: the Import code builds no HTML from strings.
    start = html.index("/* ---------- Bulk import window ----------\n")
    block = html[start:html.index("Settings (gear) menu", start)]
    assert len(block) > 20000 and "innerHTML" not in block and "insertAdjacentHTML" not in block


def test_export_page_yar_includes_shared_helpers_once(tmp_path, monkeypatch):
    """Ruling T8-R1: the exported page builds the .yar like Api.download_rules (helpers once, imports once,
    a clashing helper leaves its rule out). Runs the page's own yarFile() under node."""
    import json
    import shutil
    from pathlib import Path
    import pytest
    from artemis import app as appmod
    from artemis.bundle import resource_path
    from artemis.myhunts import save_yara
    from artemis.yara import parse_yara
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    data = tmp_path / "data"
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(data))
    helper = "private rule Shared_IsPE\n{\n    condition:\n        uint16(0) == 0x5A4D\n}\n"
    other_helper = "private rule Shared_IsPE\n{\n    condition:\n        uint16(0) == 0x4D5A\n}\n"
    save_yara(data / "my-yara", "T1059", 'import "pe"\n' + helper +
              "rule Use_A\n{\n    condition:\n        Shared_IsPE and pe.number_of_sections > 1\n}\n"
              "rule Use_B\n{\n    condition:\n        Shared_IsPE and filesize < 1MB\n}\n")
    save_yara(data / "my-yara", "T1105", other_helper + "rule Use_C\n{\n    condition:\n        Shared_IsPE\n}\n")
    _, store = appmod.build_payload(resource_path("content"), None, my_dir=data)
    rows = [r for r in store.export_rules()["yara"] if r["source"] == "mine"]
    assert all({"own_text", "imports", "depends_on", "deps_text"} <= set(r) for r in rows)
    pick = sorted(rows, key=lambda r: (r["techniques"][0], r["name"]))   # T1059 helper + A, B first; then T1105
    html = _ui_html(tmp_path)
    js = html.split("/* pure:yara-file */", 1)[1].split("/* end pure:yara-file */", 1)[0]
    script = tmp_path / "run.js"
    script.write_text(js + "\nprocess.stdout.write(yarFile(JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'))));\n",
                      encoding="utf-8")
    src = tmp_path / "rows.json"
    src.write_text(json.dumps(pick), encoding="utf-8")
    import subprocess
    out = subprocess.run([node, str(script), str(src)], capture_output=True, text=True, check=True).stdout
    rules, errors = parse_yara(out, "mine")
    names = [r.name for r in rules]
    assert errors == [] and len(names) == len(set(names)), (names, errors)
    assert set(names) == {"Shared_IsPE", "Use_A", "Use_B"} and out.count('import "pe"') == 1
    assert "// Left out: Use_C" in out or "// Left out: Shared_IsPE" in out
    assert out.startswith("// Artemis Threat Hunter — ")


def test_export_page_yar_empty_own_text_falls_back_to_text(tmp_path):
    """Like Python's `own_text or text`: a row whose own_text is empty still contributes its rule."""
    import shutil
    import subprocess
    import json
    import pytest
    from artemis.yara import parse_yara
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    js = _ui_html(tmp_path).split("/* pure:yara-file */", 1)[1].split("/* end pure:yara-file */", 1)[0]
    script = tmp_path / "run.js"
    script.write_text(js + "\nprocess.stdout.write(yarFile(JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'))));\n",
                      encoding="utf-8")
    rows = [{"name": "Empty_Own", "own_text": "", "imports": [], "depends_on": [], "deps_text": [], "source": "mine",
             "text": 'rule Empty_Own\n{\n    strings:\n        $a = "x"\n    condition:\n        $a\n}\n'}]
    src = tmp_path / "rows.json"
    src.write_text(json.dumps(rows), encoding="utf-8")
    out = subprocess.run([node, str(script), str(src)], capture_output=True, text=True, check=True).stdout
    rules, errors = parse_yara(out, "mine")
    assert errors == [] and [r.name for r in rules] == ["Empty_Own"]


# ---------------------------------------------------------------- KEDR8/rule views Task 2: Sigma and YARA views

def test_export_ui_has_rule_views_in_platform_menu(tmp_path):
    html = _ui_html(tmp_path)
    for text in ('label: "Rules"', '"SIGMA"', '"YARA"', " with Sigma rules", " with YARA rules",
                 "techniques have ", "Has Sigma", "SigmaHQ", "Generated", "No Sigma", "Has YARA", "Curated",
                 "YARA Forge", "No YARA", "artemis.view", "sigma_sources", "yara_sources"):
        assert text in html, text


def _sources(per):
    return {tid: sum(n.values()) for tid, n in per.items()}


def test_payload_carries_rule_sources_matching_coverage():
    from artemis.bundle import build_payload, resource_path
    payload, _ = build_payload(resource_path("content"))
    assert payload["sigma_sources"] and payload["yara_sources"]
    assert _sources(payload["sigma_sources"]) == payload["sigma_coverage"]
    assert _sources(payload["yara_sources"]) == payload["yara_coverage"]
    assert set(s for per in payload["sigma_sources"].values() for s in per) <= {"mine", "sigmahq", "generated"}
    assert set(s for per in payload["yara_sources"].values() for s in per) <= {"mine", "curated", "yara-forge"}


def test_export_recounts_rule_sources_from_what_it_embeds(tmp_path):
    from artemis.bundle import build_payload, resource_path
    payload, store = build_payload(resource_path("content"))
    rules = store.export_rules()
    rules["sigma"] = rules["sigma"][:3]
    yara = store.export_yara()
    out = tmp_path / "s.html"
    export_html(payload, out, yara=yara, rules=rules)
    p = _embedded(out)
    assert _sources(p["sigma_sources"]) == p["sigma_coverage"] and sum(p["sigma_coverage"].values()) == 3
    assert p["yara_sources"] == {t: {s: sum(1 for r in rs if r["source"] == s) for s in {r["source"] for r in rs}}
                                 for t, rs in p["yara"].items()}


def test_export_yara_rows_carry_parts_for_copy_all():
    from artemis.bundle import build_payload, resource_path
    _, store = build_payload(resource_path("content"))
    rows = [r for rs in store.export_yara().values() for r in rs]
    assert rows and all({"own_text", "imports", "depends_on", "deps_text"} <= set(r) for r in rows)


def test_cli_export_rule_sources_match_embedded(tmp_path, monkeypatch):
    out, _ = _cli_export(tmp_path, monkeypatch)
    p = _embedded(out)
    assert _sources(p["yara_sources"]) == p["yara_coverage"]
    assert _sources(p["sigma_sources"]) == p["sigma_coverage"]
    assert p["yara_sources"]["T1059.001"].get("mine") == 1
