import pytest
import yaml

from artemis import myhunts
from artemis.myhunts import (delete_yara, export_hunts, import_hunts, load_my_yara, save_hunt, save_yara)

R1 = 'rule Mine_One { meta: author = "me" strings: $a = "alpha-marker" $b = "beta-marker" condition: all of them }'
R2 = 'rule Mine_Two { strings: $a = "gamma-marker" $b = "delta-marker" condition: any of them }'
R1_NEW = 'rule Mine_One { strings: $a = "changed-marker" $b = "other-marker" condition: all of them }'
PE = 'import "pe"\nrule Mine_PE { strings: $a = "pe-marker" condition: pe.is_dll() and $a }'


def test_save_creates_file_and_parses(tmp_path):
    res = save_yara(tmp_path, "T1059.001", R1 + "\n" + R2, "My rules")
    assert res["rules"] == ["Mine_One", "Mine_Two"] and res["technique_id"] == "T1059.001"
    text = (tmp_path / "T1059.001.yar").read_text(encoding="utf-8")
    assert R1 in text and R2 in text  # rule text kept byte for byte
    rules, errors = load_my_yara(tmp_path)
    assert errors == [] and [r.name for r in rules] == ["Mine_One", "Mine_Two"]
    assert all(r.source == "mine" and r.techniques == ["T1059.001"] for r in rules)
    assert list(tmp_path.glob(".*tmp")) == []


def test_append_and_dedupe_by_rule_name(tmp_path):
    save_yara(tmp_path, "T1059.001", R1)
    res = save_yara(tmp_path, "T1059.001", R2 + "\n" + R1_NEW)
    assert res["replaced"] == ["Mine_One"]
    rules, _ = load_my_yara(tmp_path)
    assert [r.name for r in rules] == ["Mine_One", "Mine_Two"]  # position kept, no duplicate
    assert "changed-marker" in rules[0].text and "alpha-marker" not in rules[0].text


def test_imports_survive_merge(tmp_path):
    save_yara(tmp_path, "T1055", PE)
    save_yara(tmp_path, "T1055", R1)
    rules, errors = load_my_yara(tmp_path)
    assert errors == [] and rules[0].text.startswith('import "pe"')


@pytest.mark.parametrize("text", ["", "   ", "just some prose", "// only a comment",
                                  'rule Broken { strings: $a = "x" condition: $zzz }',
                                  "rule Open { condition: true"])
def test_rejects_text_without_a_valid_rule(tmp_path, text):
    with pytest.raises(ValueError):
        save_yara(tmp_path, "T1059.001", text)
    assert list(tmp_path.iterdir()) == []


def test_rejects_unresolved_reference_and_bad_ids(tmp_path):
    with pytest.raises(ValueError):
        save_yara(tmp_path, "T1059.001", "rule A { condition: Missing_Rule }")
    for bad in ["../evil", "T10590", "t1059.001", "T1059.001/../x", "", None]:
        with pytest.raises(ValueError):
            save_yara(tmp_path, bad, R1)
    assert list(tmp_path.iterdir()) == []


def test_private_dependency_saved_across_calls_and_protected_on_delete(tmp_path):
    helper = 'private rule Hlp { strings: $a = "h-marker" $b = "h2-marker" condition: any of them }'
    user = "rule Usr { condition: Hlp and filesize < 1MB }"
    save_yara(tmp_path, "T1059.001", helper)
    save_yara(tmp_path, "T1059.001", user)  # resolves against the stored helper
    with pytest.raises(ValueError):
        delete_yara(tmp_path, "T1059.001", "Hlp")
    assert delete_yara(tmp_path, "T1059.001", "Usr") is True
    assert delete_yara(tmp_path, "T1059.001", "Hlp") is True
    assert not (tmp_path / "T1059.001.yar").exists()


def test_delete_round_trip(tmp_path):
    save_yara(tmp_path, "T1059.001", R1 + R2)
    assert delete_yara(tmp_path, "T1059.001", "Mine_One") is True
    assert delete_yara(tmp_path, "T1059.001", "Mine_One") is False
    assert delete_yara(tmp_path, "T1003.001", "Mine_Two") is False
    assert [r.name for r in load_my_yara(tmp_path)[0]] == ["Mine_Two"]
    assert delete_yara(tmp_path, "T1059.001", "Mine_Two") is True
    assert list(tmp_path.glob("*.yar")) == []
    with pytest.raises(ValueError):
        delete_yara(tmp_path, "../x", "Mine_Two")


def test_corrupt_file_is_reported_and_never_rewritten(tmp_path):
    (tmp_path / "T1059.001.yar").write_text("rule Open { condition: true", encoding="utf-8")
    rules, errors = load_my_yara(tmp_path)
    assert rules == [] and errors
    with pytest.raises(ValueError):
        save_yara(tmp_path, "T1059.001", R1)
    assert (tmp_path / "T1059.001.yar").read_text(encoding="utf-8") == "rule Open { condition: true"


def test_stray_files_are_reported(tmp_path):
    (tmp_path / "notes.yar").write_text(R1, encoding="utf-8")
    rules, errors = load_my_yara(tmp_path)
    assert rules == [] and any("notes.yar" in e for e in errors)


def _hunt():
    return {"technique_id": "T1059.001", "title": "H", "description": "", "false_positives": "",
            "mode": "raw", "raw_queries": {"splunk_spl": "index=x"}}


def test_export_and_import_carry_yara(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    save_hunt(a, _hunt())
    ya, yb = tmp_path / "ay", tmp_path / "by"
    save_yara(ya, "T1059.001", R1 + R2)
    save_yara(ya, "T1055", PE)
    out = tmp_path / "x.artemis-hunts.yaml"
    assert export_hunts(a, out, yara_dir=ya) == 1
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert doc["format"] == "artemis-hunts/1" and len(doc["hunts"]) == 1
    assert sorted(e["technique_id"] for e in doc["yara"]) == ["T1055", "T1059.001"]
    res = import_hunts(b, out, "skip", yara_dir=yb)
    assert res["imported"] == 1 and res["errors"] == [] and res["yara_imported"] == 3
    assert [r.name for r in load_my_yara(yb)[0]] == ["Mine_PE", "Mine_One", "Mine_Two"]
    # a second import: skip keeps stored rules, replace overwrites, nothing is lost silently
    save_yara(yb, "T1059.001", R1_NEW)
    res = import_hunts(b, out, "skip", yara_dir=yb)
    assert sorted(res["yara_duplicates"]) == ["Mine_One", "Mine_PE", "Mine_Two"] and res["yara_imported"] == 0
    assert "changed-marker" in (yb / "T1059.001.yar").read_text(encoding="utf-8")
    res = import_hunts(b, out, "replace", yara_dir=yb)
    assert "alpha-marker" in (yb / "T1059.001.yar").read_text(encoding="utf-8")


def test_export_without_yara_dir_keeps_empty_list_and_old_files_import(tmp_path):
    out = tmp_path / "x.yaml"
    export_hunts(tmp_path / "h", out)
    assert yaml.safe_load(out.read_text(encoding="utf-8"))["yara"] == []
    old = tmp_path / "old.yaml"
    old.write_text("format: artemis-hunts/1\nhunts: []\n", encoding="utf-8")  # no yara key
    assert import_hunts(tmp_path / "h", old, "skip", yara_dir=tmp_path / "y")["errors"] == []


def test_import_reports_bad_yara_entries_but_keeps_hunts(tmp_path):
    f = tmp_path / "s.yaml"
    f.write_text(yaml.safe_dump({"format": "artemis-hunts/1", "hunts": [_hunt()],
                                 "yara": [{"technique_id": "T1059.001", "text": "garbage"},
                                          {"technique_id": "../x", "text": R1}, "nope",
                                          {"technique_id": "T1055", "text": PE}]}), encoding="utf-8")
    res = import_hunts(tmp_path / "h", f, "skip", yara_dir=tmp_path / "y")
    assert res["imported"] == 1 and res["yara_imported"] == 1 and len(res["errors"]) == 3
    assert [r.name for r in load_my_yara(tmp_path / "y")[0]] == ["Mine_PE"]


def test_rule_name_twice_in_one_paste_is_refused(tmp_path):
    text = R1 + "\n" + R1_NEW
    with pytest.raises(ValueError, match="rule name Mine_One is defined twice in this text"):
        save_yara(tmp_path, "T1059.001", text)
    assert not (tmp_path / "T1059.001.yar").exists()


def test_import_yara_write_error_keeps_counts(tmp_path, monkeypatch):
    src = tmp_path / "src"
    save_hunt(src / "my-hunts", {"technique_id": "T1059.001", "title": "h", "mode": "raw",
                                 "raw_queries": {"kata_7_1": "x"}})
    save_yara(src / "my-yara", "T1059.001", R1)
    save_yara(src / "my-yara", "T1003.001", R2)
    out = tmp_path / "share.yaml"
    export_hunts(src / "my-hunts", out, yara_dir=src / "my-yara")
    real = myhunts._atomic_write

    def flaky(path, text):
        if path.name == "T1003.001.yar":
            raise PermissionError(13, "Access is denied")
        return real(path, text)
    monkeypatch.setattr(myhunts, "_atomic_write", flaky)
    dst = tmp_path / "dst"
    res = import_hunts(dst / "my-hunts", out, "skip", yara_dir=dst / "my-yara")
    assert res["imported"] == 1 and res["yara_imported"] == 1
    assert any("T1003.001" in e and "denied" in e for e in res["errors"])
