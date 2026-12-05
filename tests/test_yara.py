import json
from pathlib import Path

import pytest

from artemis.__main__ import main
from artemis.yara import (YaraRule, build_yara_bundle, compile_check, load_keyword_map, load_yara_bundle,
                          map_rule, parse_yara, validate_structure)

FIX = Path(__file__).parent / "fixtures" / "yara"
CONTENT = Path(__file__).parent.parent / "content"


def _parse(name):
    return parse_yara((FIX / name).read_text(encoding="utf-8"), name)


def _by_name(rules):
    return {r.name: r for r in rules}


def _rule(text, name="R", **kw):
    return YaraRule(rule_id="x", name=name, text=text, source="t", **kw)


def test_multi_rule_file_splits_with_imports_private_and_global():
    rules, errors = _parse("multi.yar")
    assert errors == []
    assert [r.name for r in rules] == ["Needs_PE", "Helper", "Uses_Helper"]
    r = _by_name(rules)
    assert r["Needs_PE"].text.startswith('import "pe"\n')
    assert 'import "math"' not in r["Needs_PE"].text  # only the imports a rule needs
    assert "fake_from_comment" not in r["Needs_PE"].text
    assert "another_fake" not in "".join(x.text for x in rules)
    assert r["Needs_PE"].tags == ["tag_one", "T1059_001"]
    assert "private rule Helper" in r["Uses_Helper"].text
    assert r["Uses_Helper"].text.index("rule Helper") < r["Uses_Helper"].text.index("global rule Uses_Helper")
    assert r["Uses_Helper"].depends_on == ["Helper"]
    assert r["Helper"].depends_on == []
    assert r["Uses_Helper"].reference == "https://example.test/x"
    assert r["Needs_PE"].author == "Tester"
    assert all(validate_structure(x) is None for x in rules)


def test_comments_strings_hex_and_regex_do_not_split():
    rules, errors = _parse("tricky.yar")
    assert errors == []
    assert [r.name for r in rules] == ["Tricky_Rule_One", "Second_Rule"]
    assert 'rule x { inside' in rules[0].meta["note"]
    assert validate_structure(rules[0]) is None


def test_errors_are_returned_not_raised():
    rules, errors = _parse("bad.yar")
    assert any("include" in e for e in errors)
    assert any("Never_Closed" in e for e in errors)
    assert [r.name for r in rules] == ["Broken_Undefined", "Bad_Hex"]
    r = _by_name(rules)
    assert "undefined string $zzz" in validate_structure(r["Broken_Undefined"])
    assert "hex string" in validate_structure(r["Bad_Hex"])


def test_garbage_input_never_raises():
    for junk in ["", "rule", "rule x", 'rule x { strings: $a = "', "}}}{{{", "/* never closed", "rule a { condition: /x"]:
        rules, errors = parse_yara(junk, "j")
        assert isinstance(rules, list) and isinstance(errors, list)


def test_validate_structure_cases():
    ok = _rule('rule R { strings: $a = "a" $b = { 41 ?? [1-2] (42|43) } condition: all of them }')
    assert validate_structure(ok) is None
    assert validate_structure(_rule('rule R { strings: $a = "a" condition: $x }')) .endswith("undefined string $x")
    assert "no condition" in validate_structure(_rule('rule R { strings: $a = "a" }'))
    assert "unreferenced string $b" in validate_structure(_rule('rule R { strings: $a = "a" $b = "b" condition: $a }'))
    assert validate_structure(_rule('rule R { strings: $a1 = "a" $a2 = "b" condition: 1 of ($a*) }')) is None
    assert "matches no string" in validate_structure(_rule('rule R { strings: $a = "a" condition: 1 of ($q*) }'))
    assert validate_structure(_rule("rule R { condition: filesize < 1KB }")) is None
    assert "unbalanced" in validate_structure(_rule("rule R { strings: $a = { 41 (42 | 43 } condition: $a }"))
    assert validate_structure(_rule("not a rule at all")) is not None


def test_mapping_from_meta_tags_and_keywords():
    kmap = load_keyword_map(CONTENT / "yara_attack_map.yaml")
    rules, _ = _parse("multi.yar")
    r = _by_name(rules)
    map_rule(r["Needs_PE"], kmap, None)
    assert r["Needs_PE"].techniques == ["T1003.001", "T1059.001"]  # meta id plus normalised T1059_001 tag
    assert r["Needs_PE"].mapping == "ATT&CK id in rule"
    tagged = _rule("rule R { condition: true }", tags=["T1059_001"])
    map_rule(tagged, kmap, None)
    assert tagged.techniques == ["T1059.001"] and tagged.mapping == "ATT&CK id in rule"
    mapped, _ = _parse("mapped.yar")
    m = _by_name(mapped)
    map_rule(m["MAL_Win_Mimikatz_Dump"], kmap, None)
    assert m["MAL_Win_Mimikatz_Dump"].techniques == ["T1003.001"]
    assert m["MAL_Win_Mimikatz_Dump"].mapping == "keyword 'mimikatz'"
    map_rule(m["Totally_Generic_Thing"], kmap, None)
    assert m["Totally_Generic_Thing"].techniques == [] and m["Totally_Generic_Thing"].mapping is None


def test_meta_key_names_are_case_insensitive_and_repeatable():
    r = _rule("rule R { condition: true }", meta={"MITRE_ATT": ["T1003.001", "x T1055 y"], "Attack_Id": "t1021_002"})
    map_rule(r, {}, None)
    assert r.techniques == ["T1003.001", "T1055", "T1021.002"]


def test_catalog_filter_and_parent_fallback():
    mapped, _ = _parse("mapped.yar")
    m = _by_name(mapped)
    map_rule(m["Parented"], {}, {"T1059", "T1003"})
    assert m["Parented"].techniques == ["T1059"]
    k = {"mimikatz": ["T1003.001"]}
    map_rule(m["MAL_Win_Mimikatz_Dump"], k, {"T1003"})
    assert m["MAL_Win_Mimikatz_Dump"].techniques == ["T1003"]
    map_rule(m["MAL_Win_Mimikatz_Dump"], k, {"T1055"})  # nothing in the catalog: unmapped
    assert m["MAL_Win_Mimikatz_Dump"].techniques == [] and m["MAL_Win_Mimikatz_Dump"].mapping is None


def test_keywords_use_token_boundaries_and_longest_first():
    r = _rule("rule R { condition: true }", name="Blnk_Thing")
    map_rule(r, {"lnk": ["T1204.002"]}, None)
    assert r.techniques == []
    r = _rule("rule R { condition: true }", name="APT_LNK_Dropper")
    map_rule(r, {"lnk": ["T1204.002"]}, None)
    assert r.techniques == ["T1204.002"]
    r = _rule("rule R { condition: true }", name="Win_Ransomware_X")
    map_rule(r, {"ransom": ["T1"], "ransomware": ["T1486"]}, None)
    assert r.mapping == "keyword 'ransomware'"
    r = _rule("rule R { condition: true }", name="SharpHound_Collector")
    map_rule(r, {"sharphound": ["T1087.002"]}, None)
    assert r.mapping == "keyword 'sharphound'"
    r = _rule("rule R { condition: true }", name="X", meta={"description": "encoded PowerShell launcher"})
    map_rule(r, {"powershell_encoded": ["T1059.001"], "launcher": ["T1"]}, None)
    assert r.mapping == "keyword 'launcher'"  # no 'powershell encoded' adjacency
    r.meta["description"] = "Powershell-Encoded stager"
    map_rule(r, {"powershell_encoded": ["T1059.001"], "launcher": ["T1"]}, None)
    assert r.mapping == "keyword 'powershell_encoded'"


def test_shipped_data_files_load_and_cover_required_keywords():
    kmap = load_keyword_map(CONTENT / "yara_attack_map.yaml")
    for k in ["mimikatz", "lsass", "nanodump", "kerberoast", "webshell", "lockbit", "rclone", "anydesk",
              "powershell_encoded", "hta", "lnk", "upx", "dll_sideload", "wmi_persistence",
              "obfusc*", "macro", "macros", "credential_dump", "process_injection"]:
        assert k in kmap and kmap[k]
    import yaml
    na = yaml.safe_load((CONTENT / "yara_not_applicable.yaml").read_text(encoding="utf-8"))
    assert {"T1016", "T1078", "T1003.006"} <= set(na) and all(na.values())


def test_bundle_round_trip_and_counts(tmp_path):
    files = [FIX / "multi.yar", FIX / "mapped.yar", FIX / "bad.yar"]
    b = build_yara_bundle(files, CONTENT / "yara_attack_map.yaml", None, "DRL-1.1")
    assert b["rule_count"] == 6 and b["mapped_count"] == 3
    names = {r["name"] for r in b["rules"]}
    assert "Broken_Undefined" not in names and "Bad_Hex" not in names
    assert {"Broken_Undefined", "Bad_Hex"} <= {d[0] for d in b["dropped"]}
    assert b["rule_count"] - b["mapped_count"] == 3  # unmapped are kept and counted
    assert {r["name"]: r["license"] for r in b["rules"]}["Helper"] == "DRL-1.1"  # default licence applied
    p = tmp_path / "yara_bundle.json"
    p.write_text(json.dumps(b), encoding="utf-8")
    loaded = load_yara_bundle(p)
    assert [r.name for r in loaded] == [r["name"] for r in b["rules"]]
    assert loaded[0].meta == b["rules"][0]["meta"]
    assert b["rules"] == json.loads(json.dumps(b["rules"]))


def test_bundle_is_deterministic_apart_from_timestamp():
    files = [FIX / "tricky.yar", FIX / "multi.yar"]
    a = build_yara_bundle(files, CONTENT / "yara_attack_map.yaml", None, None)
    b = build_yara_bundle(list(reversed(files)), CONTENT / "yara_attack_map.yaml", None, None)
    assert a["rules"] == b["rules"]


def test_duplicate_rules_are_dropped(tmp_path):
    b = build_yara_bundle([FIX / "tricky.yar", FIX / "tricky.yar"], CONTENT / "yara_attack_map.yaml", None, None)
    assert b["rule_count"] == 2 and sum(1 for d in b["dropped"] if d[1] == "duplicate rule id") == 2


def test_load_bundle_missing_or_corrupt(tmp_path):
    assert load_yara_bundle(tmp_path / "nope.json") == []
    p = tmp_path / "b.json"
    p.write_text("{not json", encoding="utf-8")
    assert load_yara_bundle(p) == []
    p.write_text('{"rules": [{"bogus": 1}]}', encoding="utf-8")
    assert load_yara_bundle(p) == []


def test_compile_check_without_yara_leaves_none():
    try:
        import yara  # noqa: F401
        pytest.skip("yara-python installed")
    except ImportError:
        pass
    rules, _ = _parse("tricky.yar")
    compile_check(rules)
    assert all(r.compiled_ok is None for r in rules)


def test_compile_check_with_yara():
    pytest.importorskip("yara")
    good = _rule('rule R { strings: $a = "a" condition: $a }')
    bad = _rule("rule R { condition: nope }")
    compile_check([good, bad])
    assert good.compiled_ok is True and bad.compiled_ok is False
    rules, _ = _parse("multi.yar")
    compile_check(rules)
    assert all(r.compiled_ok for r in rules)


def test_cli_build_yara_bundle(tmp_path, capsys):
    out = tmp_path / "yara_bundle.json"
    assert main(["--build-yara-bundle", str(out), str(FIX / "multi.yar"), str(FIX / "bad.yar")]) == 0
    assert "rules 3, mapped 1, dropped 4" in capsys.readouterr().out
    assert len(load_yara_bundle(out)) == 3


def test_cli_build_yara_bundle_accepts_directory(tmp_path, capsys):
    d = tmp_path / "x" / "y"
    d.mkdir(parents=True)
    (d / "a.yar").write_text((FIX / "multi.yar").read_text(encoding="utf-8"), encoding="utf-8")
    (d / "note.txt").write_text("rule nope { condition: true }", encoding="utf-8")
    out = tmp_path / "b.json"
    assert main(["--build-yara-bundle", str(out), str(tmp_path / "x")]) == 0
    assert "rules 3" in capsys.readouterr().out
    (tmp_path / "empty").mkdir()
    assert main(["--build-yara-bundle", str(out), str(tmp_path / "empty")]) == 1


def test_cli_check_yara_curated_never_fails_build(capsys):
    assert main(["--check-yara-curated"]) == 0
    out = capsys.readouterr().out
    assert "yara-python" in out or "WARNING" in out or "compiled" in out


# ---- review round 1 ----

def _forge():
    rules, errors = _parse("forge.yar")
    assert errors == []
    return _by_name(rules)


def test_hex_jumps_with_spaces_and_range_validation():
    f = _forge()
    assert validate_structure(f["MAL_Test_Meta"]) is None  # `[ 2 - 4 ]`, `[-]`, `~00`, `?A`
    for bad, why in [("[-4]", "lower bound"), ("[5-2]", "reversed"), ("[]", "malformed")]:
        r = _rule('rule R { strings: $a = { 41 %s 42 } condition: $a }' % bad)
        assert why in validate_structure(r), bad
    assert validate_structure(_rule('rule R { strings: $a = { 41 [ 2 - ] 42 } condition: $a }')) is None


def test_compiled_ok_rule_is_not_dropped_by_offline_validation(monkeypatch, tmp_path):
    import artemis.yara as y
    f = tmp_path / "x.yar"
    f.write_text('rule R { strings: $a = "a" $b = "b" condition: $a }', encoding="utf-8")  # unreferenced $b
    assert build_yara_bundle([f], CONTENT / "yara_attack_map.yaml", None, None)["rule_count"] == 0
    monkeypatch.setattr(y, "compile_check", lambda rules: [setattr(r, "compiled_ok", True) for r in rules])
    assert build_yara_bundle([f], CONTENT / "yara_attack_map.yaml", None, None)["rule_count"] == 1


def test_global_rules_are_carried_by_every_rule_of_the_file():
    rules, _ = _parse("multi.yar")
    r = _by_name(rules)
    assert "global rule Uses_Helper" in r["Needs_PE"].text
    assert r["Needs_PE"].depends_on == ["Helper", "Uses_Helper"]
    # a private rule the global itself depends on must not pull the global back in (cycle)
    assert r["Helper"].depends_on == [] and "global rule" not in r["Helper"].text
    g = _by_name(parse_yara((FIX / "global.yar").read_text(encoding="utf-8"), "g")[0])
    assert g["A"].depends_on == ["OnlyPE"] and "global private rule OnlyPE" in g["A"].text
    assert g["OnlyPE"].depends_on == []
    assert g["A"].text.index("OnlyPE") < g["A"].text.index("rule A")


def test_dependency_text_is_kept_separately_for_dedup():
    r = _by_name(parse_yara((FIX / "global.yar").read_text(encoding="utf-8"), "g")[0])["B"]
    assert r.imports == ["pe"] and len(r.deps_text) == 1 and r.own_text.startswith("rule B")
    assert r.text == 'import "pe"\n' + r.deps_text[0] + "\n\n" + r.own_text + "\n"


def test_description_does_not_outrank_name():
    kmap = load_keyword_map(CONTENT / "yara_attack_map.yaml")
    r = _rule("rule R { condition: true }", name="HKTL_Mimikatz_Strings",
              meta={"description": "Detects Mimikatz credential dumping tool"})
    map_rule(r, kmap, None)
    assert r.mapping == "keyword 'mimikatz'"
    r = _rule("rule R { condition: true }", name="WEBSHELL_PHP_SQL_Injection")
    map_rule(r, kmap, None)
    assert r.mapping == "keyword 'webshell'"
    r = _rule("rule R { condition: true }", name="Generic_Thing", meta={"description": "uses rclone to exfiltrate"})
    map_rule(r, kmap, None)
    assert r.mapping == "keyword 'rclone'"  # description is the fallback
    r = _rule("rule R { condition: true }", name="X", meta={"description": "SQL injection and credential theft"})
    map_rule(r, kmap, None)
    assert r.techniques == []  # generic words no longer map


def test_stem_keywords_and_digit_suffixes():
    kmap = load_keyword_map(CONTENT / "yara_attack_map.yaml")
    for name, kw in [("SUSP_Obfuscated_JS", "obfusc*"), ("Office_Macros_Dropper", "macros"), ("Evil_Macro_Dropper", "macro"),
                     ("VBA_Macro_Dropper", "vba_macro"),
                     ("Takes_Screenshots", "screenshot*"), ("Win_Keylogger_X", "keylog*"),
                     ("RANSOM_LockBit3", "lockbit"), ("Conti2_Loader", "conti")]:
        r = _rule("rule R { condition: true }", name=name)
        map_rule(r, kmap, None)
        assert r.mapping == f"keyword '{kw}'", name
    r = _rule("rule R { condition: true }", name="Lnkx_Thing")
    map_rule(r, kmap, None)
    assert r.techniques == []


def test_macro_keyword_is_not_a_stem():
    kmap = load_keyword_map(CONTENT / "yara_attack_map.yaml")
    assert "macro*" not in kmap
    for name in ["Macromedia_Flash_Player", "Macrophage_Tool", "Macroeconomic_Data"]:
        r = _rule("rule R { condition: true }", name=name)
        map_rule(r, kmap, None)
        assert r.techniques == [], name


def test_negative_meta_and_member_identifiers():
    g = _by_name(parse_yara((FIX / "global.yar").read_text(encoding="utf-8"), "g")[0])
    assert g["A"].meta["score"] == -10
    assert _forge()["MAL_Test_Meta"].meta["score"] == -5
    assert "entropy" not in g["A"].depends_on  # math.entropy is not the rule named entropy


def test_references_outside_the_file_are_marked_and_dropped():
    g = _by_name(parse_yara((FIX / "global.yar").read_text(encoding="utf-8"), "g")[0])
    assert g["Outside"].standalone is False and g["Outside"].unresolved == ["Defined_Elsewhere"]
    assert g["Outside_Set"].unresolved == ["Nope_*"]
    assert g["A"].standalone and g["B"].standalone
    f = _forge()
    assert f["Rule_set"].standalone and f["Rule_set"].depends_on == ["IsPE", "Uses_Private"]
    assert f["Last_one"].standalone and f["Wild_Count"].standalone
    b = build_yara_bundle([FIX / "global.yar"], CONTENT / "yara_attack_map.yaml", None, None)
    assert {r["name"] for r in b["rules"]} == {"OnlyPE", "entropy", "A", "B"}
    assert sorted(d[0] for d in b["dropped"]) == ["Outside", "Outside_Set"]
    assert "outside this file" in b["dropped"][0][1]


def test_forge_shaped_file_parses_and_validates():
    f = _forge()
    assert len(f) == 8 and f["MAL_Test_Meta"].rule_id == "11111111-aaaa"
    assert f["MAL_Test_Meta"].license == "DRL 1.1"
    assert "Detects } { //" in f["MAL_Test_Meta"].meta["description"]
    for r in f.values():
        assert validate_structure(r) is None, r.name
    assert validate_structure(f["Unref_Underscore"]) is None  # `$_b` is exempt
    assert f["MAL_Test_Meta"].techniques == []
    map_rule(f["MAL_Test_Meta"], {}, None)
    assert f["MAL_Test_Meta"].techniques == ["T1059.001", "T1027"]


def test_cli_build_yara_bundle_fails_when_nothing_parses_or_path_missing(tmp_path, capsys):
    out = tmp_path / "b.json"
    assert main(["--build-yara-bundle", str(out), str(tmp_path / "missing-dir")]) != 0
    assert not out.exists()
    junk = tmp_path / "junk.yar"
    junk.write_text("this is not yara at all", encoding="utf-8")
    assert main(["--build-yara-bundle", str(out), str(junk)]) != 0
    assert not out.exists()
    assert main(["--build-yara-bundle", str(out), str(FIX / "multi.yar"), str(tmp_path / "gone.yar")]) != 0
