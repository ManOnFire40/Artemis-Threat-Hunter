import yaml
import pytest

from artemis.myhunts import data_dir, export_hunts, import_hunts
from artemis.mysigma import DuplicateError, delete_sigma, get_sigma, load_my_sigma, save_sigma
from artemis.sigma_rules import text_rule_id

RULE = ("title: Whoami  \r\n"
        "id: 11111111-2222-3333-4444-555555555555\r\n"
        "# a comment that must survive   \r\n"
        "tags:\r\n  - attack.t1033\r\n"
        "logsource:\r\n  category: process_creation\r\n  product: windows\r\n"
        "detection:\r\n  sel:\r\n    Image|endswith: '\\whoami.exe'\r\n  condition: sel\r\n")
NOTAG = ("title: No tag\nid: abc-1\nlogsource:\n  category: process_creation\n"
         "detection:\n  sel:\n    Image|endswith: '\\x.exe'\n  condition: sel\n")
NOID = NOTAG.replace("id: abc-1\n", "")


def read(d, name):
    return (d / name).read_bytes().decode("utf-8")


def test_data_dir_creates_my_sigma(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path / "dd"))
    assert (data_dir() / "my-sigma").is_dir()


def test_round_trip_byte_exact(tmp_path):
    res = save_sigma(tmp_path, RULE, None, author="me")
    assert res == {"rule_id": "11111111-2222-3333-4444-555555555555", "techniques": ["T1033"], "replaced": False}
    assert read(tmp_path, "11111111-2222-3333-4444-555555555555.yml") == RULE
    rules, errors = load_my_sigma(tmp_path)
    assert errors == [] and len(rules) == 1
    r = rules[0]
    assert r.text == RULE and r.source == "mine" and r.techniques == ["T1033"] and r.author == "me"
    assert r.created and r.created.endswith("Z") and r.modified
    assert get_sigma(tmp_path, r.rule_id)["text"] == RULE


def test_supplied_techniques_union_and_stored_beside_text(tmp_path):
    res = save_sigma(tmp_path, RULE, ["t1059.001", "T1033"])
    assert res["techniques"] == ["T1059.001", "T1033"]
    assert read(tmp_path, res["rule_id"] + ".yml") == RULE
    r = load_my_sigma(tmp_path)[0][0]
    assert r.techniques == ["T1059.001", "T1033"] and r.mapping["T1033"] == "tag attack.t1033" and r.mapping["T1059.001"] == "filed by you"


def test_no_technique_rejected(tmp_path):
    with pytest.raises(ValueError, match="technique"):
        save_sigma(tmp_path, NOTAG, None)
    with pytest.raises(ValueError, match="technique"):
        save_sigma(tmp_path, NOTAG, [])
    with pytest.raises(ValueError, match="technique"):
        save_sigma(tmp_path, NOTAG, ["nope"])
    assert list(tmp_path.iterdir()) == []
    assert save_sigma(tmp_path, NOTAG, ["T1059"])["techniques"] == ["T1059"]


def test_invalid_rule_rejected(tmp_path):
    with pytest.raises(ValueError, match="line"):
        save_sigma(tmp_path, "title: x\n", ["T1059"])
    assert list(tmp_path.iterdir()) == []


def test_sha_id_and_windows_safe_file_name(tmp_path):
    res = save_sigma(tmp_path, NOID, ["T1059"])
    assert res["rule_id"] == text_rule_id(NOID) and ":" in res["rule_id"]
    names = [p.name for p in tmp_path.iterdir()]
    assert all(":" not in n for n in names)
    r = load_my_sigma(tmp_path)[0][0]
    assert r.rule_id == res["rule_id"] and r.text == NOID
    assert get_sigma(tmp_path, res["rule_id"])["text"] == NOID
    assert delete_sigma(tmp_path, res["rule_id"]) is True
    assert load_my_sigma(tmp_path) == ([], []) and not list(tmp_path.glob("*.yml"))


def test_duplicate_error_replace_keep_both(tmp_path):
    save_sigma(tmp_path, RULE, None)
    with pytest.raises(DuplicateError):
        save_sigma(tmp_path, RULE, None)
    new = RULE.replace("Whoami", "Whoami v2")
    first = get_sigma(tmp_path, "11111111-2222-3333-4444-555555555555")
    res = save_sigma(tmp_path, new, None, on_duplicate="replace")
    assert res["replaced"] is True
    got = get_sigma(tmp_path, res["rule_id"])
    assert got["text"] == new and got["created"] == first["created"] and got["modified"] > first["modified"]
    a = save_sigma(tmp_path, RULE, None, on_duplicate="keep_both")
    b = save_sigma(tmp_path, RULE, None, on_duplicate="keep_both")
    assert (a["rule_id"], b["rule_id"]) == (res["rule_id"] + "-2", res["rule_id"] + "-3")
    rules, errors = load_my_sigma(tmp_path)
    assert errors == [] and sorted(r.rule_id for r in rules) == [res["rule_id"], a["rule_id"], b["rule_id"]]
    assert {r.rule_id: r.text for r in rules}[a["rule_id"]] == RULE


def test_keep_both_on_sha_id(tmp_path):
    first = save_sigma(tmp_path, NOID, ["T1059"])
    second = save_sigma(tmp_path, NOID, ["T1059"], on_duplicate="keep_both")
    assert second["rule_id"] == first["rule_id"] + "-2"
    assert len({p.name.lower() for p in tmp_path.glob("*.yml")}) == 2


def test_author_default_and_kept_on_update(tmp_path, monkeypatch):
    monkeypatch.setenv("USERNAME", "alice")
    save_sigma(tmp_path, RULE, None)
    assert load_my_sigma(tmp_path)[0][0].author == "alice"
    monkeypatch.setenv("USERNAME", "bob")
    save_sigma(tmp_path, RULE, None, on_duplicate="replace")
    assert load_my_sigma(tmp_path)[0][0].author == "alice"


def test_edit_by_rule_id(tmp_path):
    first = save_sigma(tmp_path, RULE, None)
    edited = RULE.replace("id: 11111111-2222-3333-4444-555555555555", "id: other")
    res = save_sigma(tmp_path, edited, None, rule_id=first["rule_id"], on_duplicate="replace")
    assert res["rule_id"] == first["rule_id"] and res["replaced"]
    assert [r.rule_id for r in load_my_sigma(tmp_path)[0]] == [first["rule_id"]]


def test_orphan_file_loads_from_tags(tmp_path):
    (tmp_path / "x.yml").write_bytes(RULE.encode())
    rules, errors = load_my_sigma(tmp_path)
    assert errors == [] and rules[0].techniques == ["T1033"] and rules[0].text == RULE
    assert rules[0].rule_id == "11111111-2222-3333-4444-555555555555" or rules[0].rule_id == "x"


def test_orphan_file_without_technique_is_error(tmp_path):
    (tmp_path / "x.yml").write_text(NOTAG)
    save_sigma(tmp_path, RULE, None)
    rules, errors = load_my_sigma(tmp_path)
    assert len(rules) == 1 and len(errors) == 1 and "x.yml" in errors[0] and "technique" in errors[0]


def test_orphan_index_entry_is_error(tmp_path):
    res = save_sigma(tmp_path, RULE, None)
    save_sigma(tmp_path, NOTAG, ["T1059"])
    (tmp_path / (res["rule_id"] + ".yml")).unlink()
    rules, errors = load_my_sigma(tmp_path)
    assert [r.rule_id for r in rules] == ["abc-1"]
    assert len(errors) == 1 and res["rule_id"] in errors[0]


def test_corrupt_index_lists_error_rules_load_from_tags(tmp_path):
    save_sigma(tmp_path, RULE, ["T1059"])
    (tmp_path / "index.yaml").write_text("{{{ not yaml: [", encoding="utf-8")
    rules, errors = load_my_sigma(tmp_path)
    assert len(rules) == 1 and rules[0].techniques == ["T1033"]
    assert errors and "index.yaml" in errors[0]
    with pytest.raises(ValueError, match="index.yaml"):
        save_sigma(tmp_path, NOTAG, ["T1059"])
    assert (tmp_path / "index.yaml").read_text() == "{{{ not yaml: ["
    for bad in ("- a\n- b\n", "a: 5\n"):
        (tmp_path / "index.yaml").write_text(bad)
        rules, errors = load_my_sigma(tmp_path)
        assert len(rules) == 1


def test_index_entry_traversal_file_ignored(tmp_path):
    save_sigma(tmp_path, RULE, None)
    idx = yaml.safe_load((tmp_path / "index.yaml").read_text())
    idx["evil"] = {"techniques": ["T1059"], "file": "../secret.yml"}
    (tmp_path / "index.yaml").write_text(yaml.safe_dump(idx))
    (tmp_path.parent / "secret.yml").write_text(NOTAG)
    rules, errors = load_my_sigma(tmp_path)
    assert [r.rule_id for r in rules] == ["11111111-2222-3333-4444-555555555555"] and errors


def test_load_never_raises(tmp_path):
    assert load_my_sigma(tmp_path / "missing") == ([], [])
    (tmp_path / "bad.yml").write_bytes(b"\xff\xfe\x00bad")
    (tmp_path / "dir.yml").mkdir()
    rules, errors = load_my_sigma(tmp_path)
    assert rules == [] and len(errors) == 2


def test_delete_missing(tmp_path):
    assert delete_sigma(tmp_path, "nope") is False
    assert get_sigma(tmp_path, "nope") is None


def test_export_import_identical_text(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    save_sigma(src, RULE, ["T1059"], author="alice")
    save_sigma(src, RULE, None, on_duplicate="keep_both")
    save_sigma(src, NOID, ["T1047"])
    out = tmp_path / "share.yaml"
    (tmp_path / "h").mkdir()
    export_hunts(tmp_path / "h", out, sigma_dir=src)
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert doc["format"] == "artemis-hunts/1" and len(doc["sigma"]) == 3
    assert set(doc["sigma"][0]) == {"rule_id", "text", "techniques", "author", "created", "modified"}
    res = import_hunts(tmp_path / "h2", out, "skip", sigma_dir=dst)
    assert res["sigma_imported"] == 3 and res["sigma_duplicates"] == [] and res["errors"] == []
    a = {r.rule_id: (r.text, r.techniques, r.author) for r in load_my_sigma(src)[0]}
    b = {r.rule_id: (r.text, r.techniques, r.author) for r in load_my_sigma(dst)[0]}
    assert a == b and len(a) == 3
    again = import_hunts(tmp_path / "h2", out, "skip", sigma_dir=dst)
    assert again["sigma_imported"] == 0 and len(again["sigma_duplicates"]) == 3
    rep = import_hunts(tmp_path / "h2", out, "replace", sigma_dir=dst)
    assert rep["sigma_imported"] == 3 and len(rep["sigma_duplicates"]) == 3
    kb = import_hunts(tmp_path / "h2", out, "keep_both", sigma_dir=dst)
    assert kb["sigma_imported"] == 3 and len(load_my_sigma(dst)[0]) == 6


def test_old_export_without_sigma_imports(tmp_path):
    src = tmp_path / "old.yaml"
    src.write_text("format: artemis-hunts/1\nhunts: []\nyara: []\n")
    res = import_hunts(tmp_path / "h", src, "skip", sigma_dir=tmp_path / "s")
    assert res["errors"] == [] and res["sigma_imported"] == 0 and res["sigma_duplicates"] == []
    plain = import_hunts(tmp_path / "h", src, "skip")
    assert "sigma_imported" not in plain


def test_import_bad_sigma_entries_listed(tmp_path):
    src = tmp_path / "s.yaml"
    src.write_text(yaml.safe_dump({"format": "artemis-hunts/1", "hunts": [], "sigma": [
        "junk", {"rule_id": "a", "text": 5}, {"rule_id": "b", "text": NOTAG, "techniques": []},
        {"rule_id": "c", "text": RULE, "techniques": ["T1059"]}]}))
    res = import_hunts(tmp_path / "h", src, "skip", sigma_dir=tmp_path / "s")
    assert res["sigma_imported"] == 1 and len(res["errors"]) == 3
    src.write_text("format: artemis-hunts/1\nhunts: []\nsigma: 5\n")
    res = import_hunts(tmp_path / "h", src, "skip", sigma_dir=tmp_path / "s")
    assert res["errors"] and "sigma" in res["errors"][0]


def test_sanitised_names_never_collide_and_index_maps_file(tmp_path):
    a = save_sigma(tmp_path, NOTAG.replace("abc-1", "a:b"), ["T1059"])
    b = save_sigma(tmp_path, NOTAG.replace("abc-1", "a_b"), ["T1059"])
    c = save_sigma(tmp_path, NOTAG.replace("abc-1", "CON"), ["T1059"])
    assert (a["rule_id"], b["rule_id"], c["rule_id"]) == ("a:b", "a_b", "CON")
    idx = yaml.safe_load((tmp_path / "index.yaml").read_text())
    assert "file" not in idx["a:b"] and idx["a_b"]["file"] == "a_b-2.yml"
    assert get_sigma(tmp_path, "a_b")["text"].count("a_b") == 1
    rules, errors = load_my_sigma(tmp_path)
    assert errors == [] and sorted(r.rule_id for r in rules) == ["CON", "a:b", "a_b"]
    assert not any(p.stem.lower() == "con" for p in tmp_path.glob("*.yml"))
    assert delete_sigma(tmp_path, "a:b") and get_sigma(tmp_path, "a_b") is not None


def test_supplied_list_is_authoritative_remove_tag_technique(tmp_path):
    res = save_sigma(tmp_path, RULE, ["T1059"])
    assert res["techniques"] == ["T1059"]
    r = load_my_sigma(tmp_path)[0][0]
    assert r.techniques == ["T1059"] and r.resolved_techniques == ["T1059"] and r.mapping == {"T1059": "filed by you"}
    assert get_sigma(tmp_path, res["rule_id"])["techniques"] == ["T1059"]
    out = tmp_path / "x.yaml"
    export_hunts(tmp_path / "h", out, sigma_dir=tmp_path)
    dst = tmp_path / "dst"
    import_hunts(tmp_path / "h2", out, "skip", sigma_dir=dst)
    assert load_my_sigma(dst)[0][0].techniques == ["T1059"]
    with pytest.raises(ValueError, match="technique"):
        save_sigma(tmp_path, RULE, [], on_duplicate="replace")
    assert save_sigma(tmp_path, RULE, None, on_duplicate="replace")["techniques"] == ["T1033"]


def test_new_rule_index_failure_leaves_no_orphan(tmp_path, monkeypatch):
    import artemis.mysigma as m
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(m, "_write_index", boom)
    with pytest.raises(OSError):
        save_sigma(tmp_path, RULE, None)
    assert not list(tmp_path.glob("*.yml"))


def test_import_rejects_bad_storage_ids(tmp_path):
    src = tmp_path / "s.yaml"
    src.write_text(yaml.safe_dump({"format": "artemis-hunts/1", "hunts": [], "sigma": [
        {"rule_id": "../x", "text": RULE}, {"rule_id": "a" * 129, "text": RULE},
        {"rule_id": "a\x01b", "text": RULE}, {"rule_id": 5, "text": RULE}]}))
    res = import_hunts(tmp_path / "h", src, "skip", sigma_dir=tmp_path / "s")
    assert res["sigma_imported"] == 0 and len(res["errors"]) == 4
    assert not list((tmp_path / "s").glob("*"))


# ---------------------------------------------------------------- SigmaBatch (bulk import)

def _rule(i, tag="attack.t1059.001"):
    return (f"title: R{i}\nid: 0000000{i}-0000-0000-0000-000000000000\nlogsource:\n  category: process_creation\n"
            f"  product: windows\ndetection:\n  s:\n    Image|endswith: x{i}.exe\n  condition: s\ntags:\n  - {tag}\n")


def test_batch_matches_sequential_saves(tmp_path):
    from artemis.mysigma import SigmaBatch
    seq, bat = tmp_path / "seq", tmp_path / "bat"
    for i in range(1, 6):
        save_sigma(seq, _rule(i), ["T1003"], author="a")
    save_sigma(seq, _rule(2), ["T1055"], author="a", on_duplicate="keep_both")
    save_sigma(seq, _rule(3), ["T1055"], author="a", on_duplicate="replace")
    with SigmaBatch(bat) as b:
        for i in range(1, 6):
            b.save(_rule(i), ["T1003"], author="a")
        b.save(_rule(2), ["T1055"], author="a", on_duplicate="keep_both")
        b.save(_rule(3), ["T1055"], author="a", on_duplicate="replace")
        with pytest.raises(DuplicateError):
            b.save(_rule(1), ["T1003"])
        assert b.pending == 7
    def snap(d):
        idx = yaml.safe_load((d / "index.yaml").read_text())
        return {k: v["techniques"] for k, v in idx.items()}, sorted(p.name for p in d.glob("*.yml")), \
            {p.name: p.read_bytes() for p in d.glob("*.yml")}
    assert snap(seq) == snap(bat)


def test_batch_flush_failure_rolls_back_new_files(tmp_path, monkeypatch):
    from artemis import mysigma
    from artemis.mysigma import SigmaBatch
    save_sigma(tmp_path, _rule(1), ["T1003"])
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    with pytest.raises(OSError):
        with SigmaBatch(tmp_path) as b:
            b.save(_rule(2), ["T1003"])
            monkeypatch.setattr(mysigma, "_write_index", lambda *a, **k: (_ for _ in ()).throw(OSError("x")))
            b.flush()
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
    assert mysigma._LOCK.acquire(blocking=False)  # lock released
    mysigma._LOCK.release()


def test_batch_corrupt_index_refuses_saves(tmp_path):
    from artemis.mysigma import SigmaBatch
    tmp_path.mkdir(exist_ok=True)
    (tmp_path / "index.yaml").write_text("[not: a mapping")
    with SigmaBatch(tmp_path) as b:
        with pytest.raises(ValueError, match="index.yaml"):
            b.save(_rule(1), ["T1003"])
    assert not list(tmp_path.glob("*.yml"))
