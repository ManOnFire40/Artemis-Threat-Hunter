import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(args, env_extra=None):
    env = {**os.environ, **(env_extra or {})}
    return subprocess.run([sys.executable, *args], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def test_launcher_survives_package_dir_on_sys_path():
    # PyInstaller puts the entry script's directory on sys.path; a module named
    # like a stdlib module inside artemis/ must not shadow it.
    env = {"PYTHONPATH": os.pathsep.join(["artemis", "."])}
    r = _run(["-c", "import artemis_main"], env)
    assert r.returncode == 0, r.stderr


def test_launcher_script_exports_html(tmp_path):
    out = tmp_path / "a.html"
    r = _run(["artemis_main.py", "--export-html", str(out)])
    assert r.returncode == 0, r.stderr
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html")


def test_no_module_shadows_stdlib():
    for p in (ROOT / "artemis").glob("*.py"):
        assert p.stem not in sys.stdlib_module_names, p.name


def test_bat_downloads_catalog_and_sigma():
    bat = (ROOT / "build_windows.bat").read_text(encoding="utf-8")
    assert "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json" in bat
    assert "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip" in bat
    assert "--build-catalog" in bat and "--build-sigma-bundle" in bat
    assert "WARNING" in bat and "[10/10]" in bat and "Expand-Archive" in bat


def test_bat_is_crlf():
    raw = (ROOT / "build_windows.bat").read_bytes()
    assert b"\r\n" in raw
    assert raw.count(b"\n") == raw.count(b"\r\n")


def test_generated_content_gitignored():
    lines = (ROOT / ".gitignore").read_text().split()
    assert "content/attack_catalog.json" in lines
    assert "content/sigma_bundle.json" in lines
    assert "content/sigma_bundle_skipped.json" in lines


def test_notice_credits_sources():
    text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "MITRE ATT&CK" in text and "SigmaHQ" in text and "Detection Rule License" in text


def test_bat_download_hardening():
    bat = (ROOT / "build_windows.bat").read_text(encoding="utf-8")
    assert bat.count("$ProgressPreference = 'SilentlyContinue'") == 5  # catalog, sigma download + unpack fallback, yara download + unpack fallback
    assert bat.count("DefaultCredentials") == 3  # catalog, sigma, yara
    assert "if errorlevel" not in bat and "neq 0" in bat
    assert "sigma_bundle_skipped.json" in bat and "C:\\Tools\\artemis" in bat


def test_bat_skipped_list_move_is_reachable():
    bat = (ROOT / "build_windows.bat").read_text(encoding="utf-8")
    lines = [l.strip() for l in bat.splitlines()]
    label = lines.index(":bundle_done")
    move = next(i for i, l in enumerate(lines) if l.startswith("if exist") and "move /y" in l and "sigma_bundle_skipped.json" in l)
    assert move == label + 1  # both the success and failure paths reach the label


def test_bat_sigma_step_is_fast_and_skippable():
    bat = (Path(__file__).parents[1] / "build_windows.bat").read_text()
    assert "curl.exe -L --fail --retry 3 --connect-timeout 30 --max-time 900" in bat
    assert '-TimeoutSec 900' in bat
    assert 'tar.exe -xf "build\\sigma.zip"' in bat and '"sigma-master/rules/windows"' in bat
    assert '"nosigma"' in bat and "goto :sigma_skip_requested" in bat
    assert 'if exist "sigma-master.zip" goto :sigma_local' in bat


def test_bat_yara_forge_step():
    bat = (ROOT / "build_windows.bat").read_text(encoding="utf-8")
    assert "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip" in bat
    assert '"noyara"' in bat and "yara-forge-rules-core.zip" in bat
    assert "[6/10] Downloading YARA Forge core rules" in bat and "[7/10] Building the YARA bundle" in bat
    assert "--build-yara-bundle" in bat and "--check-yara-curated" in bat
    assert "pip install yara-python --quiet" in bat
    assert 'tar.exe -xf "build\\yara-forge.zip" -C "build\\yara"' in bat
    assert "[1/10]" in bat and "/8]" not in bat
    assert bat.count("-TimeoutSec 900") == 3  # catalog, sigma, yara
    assert '--add-data "content;content"' in bat  # ships content\\yara\\curated and the yara_*.yaml files
    assert "--exclude-module yara" in bat
    assert (ROOT / "content" / "yara" / "curated").is_dir()


def test_bat_labels_unique():
    bat = (ROOT / "build_windows.bat").read_text(encoding="utf-8")
    labels = [l.strip() for l in bat.splitlines() if l.startswith(":") and not l.startswith("::")]
    assert len(labels) == len(set(labels))


def test_yara_bundle_gitignored_and_notice():
    lines = (ROOT / ".gitignore").read_text().split()
    assert "content/yara_bundle.json" in lines
    assert "YARA Forge" in (ROOT / "NOTICE").read_text(encoding="utf-8")


def test_bat_onedir_note_sits_under_onedir_line_and_zips_ignored():
    lines = (ROOT / "build_windows.bat").read_bytes().decode("utf-8").split("\r\n")
    i = next(n for n, line in enumerate(lines) if "build_windows.bat onedir " in line)
    assert "(use when AppLocker/AV blocks the" in lines[i + 1]
    assert "single file unpacking into" in lines[i + 2]
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert "sigma-master.zip" in ignored and "yara-forge-rules-core.zip" in ignored


def test_bat_catalog_step_is_fast_visible_and_skippable():
    bat = (ROOT / "build_windows.bat").read_text(encoding="utf-8")
    step = bat[bat.index("[4/10]"):bat.index("[5/10]")]
    url = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
    assert "curl.exe -L --fail --retry 3 --connect-timeout 30 --max-time 900" in step and url in step
    assert "-TimeoutSec 900" in step                      # PowerShell fallback cannot hang forever
    assert 'if exist "enterprise-attack.json"' in step    # offline copy next to the script
    assert "if defined NOATTACK" in step
    assert '"noattack" set "NOATTACK=1"' in bat
    assert "Building the technique catalog" in step       # visible between download and parse


def test_bat_ships_openpyxl_and_has_no_new_download():
    bat = (ROOT / "build_windows.bat").read_text(encoding="utf-8")
    assert "--collect-submodules openpyxl" in bat      # imported lazily by the spreadsheet import
    assert "--hidden-import et_xmlfile" in bat
    assert "[10/10]" in bat and "/11]" not in bat      # no extra build step
    assert bat.count("-TimeoutSec 900") == 3           # still only catalog, sigma, yara downloads
    step = bat[bat.index("[8/10]"):bat.index("[9/10]")]
    assert "rule text" in step.lower()                 # the Sigma bundle step says it keeps the rule text
    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "openpyxl" in reqs


def test_notice_credits_generated_sigma_and_openpyxl():
    text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "openpyxl" in text and "et_xmlfile" in text and "MIT" in text
    assert "Sigma generated from" in text and "Artemis curated" in text
    assert "your own hunts" in text and "no licence" in text
    assert "Detection Rule License" in text and "rule text" in text.lower()


def test_notice_carries_openpyxl_and_et_xmlfile_copyright():
    text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Copyright (c) 2010 openpyxl" in text
    assert "Copyright (c) 2010 openpyxl" in text and "et_xmlfile" in text
    assert "Permission is hereby granted, free of charge" in text
    assert "THE SOFTWARE IS PROVIDED \"AS IS\"" in text
