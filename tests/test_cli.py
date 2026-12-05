import json
from pathlib import Path

from artemis.__main__ import main

FIX = Path(__file__).parent / "fixtures"


def test_cli_build_catalog(tmp_path):
    out = tmp_path / "attack_catalog.json"
    assert main(["--build-catalog", str(FIX / "attack" / "mini-enterprise.json"), str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["techniques"] and data["source"].startswith("mitre-attack")


def test_cli_build_sigma_bundle(tmp_path, capsys):
    out = tmp_path / "sub" / "sigma_bundle.json"
    assert main(["--build-sigma-bundle", str(out), str(FIX / "sigma")]) == 0
    bundle = json.loads(out.read_text(encoding="utf-8"))
    skipped = json.loads((out.parent / "sigma_bundle_skipped.json").read_text(encoding="utf-8"))
    assert bundle["rule_count"] == 2 and len(skipped) == 4
    assert "converted 2, skipped 4" in capsys.readouterr().out


def test_cli_with_sigmahq_text_flag_is_known(tmp_path):
    out = tmp_path / "x.html"
    assert main(["--export-html", str(out), "--with-sigmahq-text"]) == 0
    assert out.stat().st_size > 10_000
