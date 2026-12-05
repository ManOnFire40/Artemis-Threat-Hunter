import re
from pathlib import Path

import pytest

from artemis.yara import _parse, load_keyword_map, map_rule, parse_yara, validate_structure

CONTENT = Path(__file__).resolve().parent.parent / "content"
CURATED = CONTENT / "yara" / "curated"
ID_FORMAT = re.compile(r"T\d{4}(\.\d{3})?")
TARGETS = {"T1505.003", "T1486", "T1003.001", "T1558.003", "T1550.002", "T1059.001", "T1218.005", "T1059.005",
           "T1204.002", "T1547.009", "T1027.010", "T1105", "T1572", "T1219", "T1567.002", "T1560.001",
           "T1003.003", "T1055", "T1546.010", "T1197", "T1127.001", "T1218.010", "T1220"}


def _all():
    out = []
    for f in sorted(CURATED.glob("*.yar")):
        rules, errors = parse_yara(f.read_text(encoding="utf-8"), "curated")
        assert errors == [], (f.name, errors)
        out += [(f, r) for r in rules]
    return out


def test_curated_rules_parse_and_validate():
    rules = _all()
    assert len(rules) >= 25
    names = [r.name for _, r in rules]
    assert len(names) == len(set(names))
    for f, r in rules:
        assert validate_structure(r) is None, r.name
        assert r.standalone and r.unresolved == [] and r.depends_on == [], r.name
        assert r.name.startswith("Artemis_")


def test_curated_rules_have_required_meta_and_catalog_format_ids():
    covered = set()
    for _, r in _all():
        m = r.meta
        assert m.get("author") == "Artemis" and m.get("license") == "DRL 1.1", r.name
        assert str(m.get("description", "")).strip() and str(m.get("reference", "")).startswith("https://"), r.name
        ids = [x.strip() for x in str(m["mitre_attack"]).split(",")]
        assert ids and all(ID_FORMAT.fullmatch(i) for i in ids), r.name
        map_rule(r, {}, None)
        assert r.techniques == ids and r.mapping == "ATT&CK id in rule", r.name
        covered.update(ids)
    assert TARGETS <= covered, sorted(TARGETS - covered)


def test_curated_rules_are_specific_and_bounded():
    for f, r in _all():
        p = _parse(r.own_text)[1][0]
        assert len(p.strings) >= 2, f"{r.name}: a single string is too weak"
        assert "filesize" in r.own_text, f"{r.name}: no filesize bound"
        # no single-string trigger: a lone `$x` or `any of them` over one string is not allowed
        assert "1 of them" not in r.own_text


def test_curated_files_are_plain_text_patterns_not_samples():
    for f in CURATED.glob("*.yar"):
        raw = f.read_bytes()
        assert len(raw) < 20_000 and raw.isascii(), f.name
        assert b"MZ\x90" not in raw


def test_low_confidence_rule_says_so():
    r = next(r for _, r in _all() if "T1546.010" in r.meta["mitre_attack"])
    assert "low confidence" in r.meta["description"].lower() and r.meta.get("confidence") == "low"


def test_curated_rules_compile_with_yara_python():
    yara = pytest.importorskip("yara")
    for _, r in _all():
        yara.compile(source=r.text)


def test_macromedia_does_not_map():
    from artemis.yara import YaraRule
    kmap = load_keyword_map(CONTENT / "yara_attack_map.yaml")
    r = YaraRule(rule_id="x", name="Macromedia_Flash", text="rule R { condition: true }", source="t")
    map_rule(r, kmap, None)
    assert r.techniques == []


def test_encrypted_rclone_header_branch_is_not_anchored_at_zero():
    # rclone writes "# Encrypted rclone configuration File", a blank line, then RCLONE_ENCRYPT_V0:
    sample = "# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\nabcdef\n"
    r = next(r for _, r in _all() if r.name == "Artemis_Rclone_Config_Cloud_Remote")
    p = _parse(r.own_text)[1][0]
    strings = {sid: val for sid, _, val in p.strings}
    assert strings["enchdr"] in sample and strings["encrypted"] in sample
    assert sample.index(strings["encrypted"]) > 0  # an "at 0" anchor alone could never match this file
    cond = " ".join(t.val for t in p.cond)
    assert "$encrypted in ( 0 .. 128 )" in cond and "$enchdr in ( 0 .. 64 )" in cond
    assert sample.index(strings["encrypted"]) <= 128 and sample.index(strings["enchdr"]) <= 64


# ---- final review items 8-10: scripts.yar coverage gaps

def _rule(name):
    return next(r for _, r in _all() if r.name == name)


def _string_line(rule, ident):
    m = re.search(r"^\s*\$" + re.escape(ident) + r"\s*=\s*(.+?)\s*$", rule.text, re.M)
    assert m, (rule.name, ident)
    return m.group(1)


def _yara_regex(line):
    m = re.fullmatch(r"/(.*)/\s*(nocase)?", line)
    assert m, line
    return re.compile(m.group(1), re.I if m.group(2) else 0)


@pytest.mark.parametrize("name", ["Artemis_HTA_ActiveX_Shell", "Artemis_Scriptlet_SCT_ActiveX_Shell"])
def test_run_pattern_matches_paren_less_vbscript_calls(name):
    run = _yara_regex(_string_line(_rule(name), "run"))
    for call in ('sh.Run "cmd /c calc", 0', "sh.Exec(\"calc\")", 'o.run("calc")'):
        assert run.search(call), (name, call)
    assert not run.search("x.Running = 1")


def test_xsl_rule_accepts_vbscript_createobject():
    r = _rule("Artemis_XSL_Msxsl_Script_Shell")
    assert _string_line(r, "co") == '"CreateObject" ascii nocase'
    cond = " ".join(r.text.split("condition:")[1].split())
    assert "1 of ($ax, $co)" in cond and "$ns" in cond and "$sc" in cond and "1 of ($ss*)" in cond
    assert "1 of ($sh*)" in cond and "and $ax and" not in cond


def test_powershell_rule_strings_also_match_utf16le():
    r = _rule("Artemis_PowerShell_EncodedCommand_Script")
    for ident in ("enc", "opt1", "opt2", "opt3", "opt4", "opt5"):
        assert re.search(r"\bwide\b", _string_line(r, ident)), ident
        assert re.search(r"\bascii\b", _string_line(r, ident)), ident


def test_script_rules_match_samples_with_yara_python():
    yara = pytest.importorskip("yara")
    hta = yara.compile(source=_rule("Artemis_HTA_ActiveX_Shell").text)
    assert hta.match(data=b'<hta:application id=x>\n<script language="VBScript">\n'
                          b'Set s = CreateObject("WScript.Shell")\ns.Run "calc", 0\n</script>')
    xsl = yara.compile(source=_rule("Artemis_XSL_Msxsl_Script_Shell").text)
    assert xsl.match(data=b'<xsl:stylesheet xmlns:msxsl="urn:schemas-microsoft-com:xslt">'
                          b'<msxsl:script language="VBScript">CreateObject("WScript.Shell").Run "calc"'
                          b'</msxsl:script></xsl:stylesheet>')
    ps = yara.compile(source=_rule("Artemis_PowerShell_EncodedCommand_Script").text)
    body = "powershell -nop -w hidden -enc " + "A" * 100
    assert ps.match(data=body.encode("utf-16-le"))
