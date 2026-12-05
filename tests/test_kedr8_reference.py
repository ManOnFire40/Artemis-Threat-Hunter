"""Sanity checks for content/kedr8_reference.yaml (KEDR Expert 8.0 help reference)."""
from pathlib import Path

import yaml

REF = Path(__file__).resolve().parent.parent / "content" / "kedr8_reference.yaml"
VOCAB = Path(__file__).resolve().parent.parent / "content" / "vocabulary.yaml"


def _load():
    return yaml.safe_load(REF.read_text(encoding="utf-8"))


def test_loads_and_has_sections():
    ref = _load()
    for key in ("source", "sql", "event_types", "common_fields"):
        assert key in ref
    assert ref["source"]["version"] == "8.0"
    assert ref["sql"]["default_limit"] == 250


def test_every_event_type_has_page_and_fields():
    ref = _load()
    assert ref["event_types"]
    for et in ref["event_types"]:
        assert str(et.get("page", "")).isdigit(), et.get("name")
        assert et.get("name")
        assert et["fields"], et["name"]


def test_event_type_value_requires_source():
    for et in _load()["event_types"]:
        if et.get("event_type") is not None:
            assert et.get("event_type_source"), et["name"]
        else:
            assert et.get("event_type_source") is None, et["name"]


def test_field_names_nonempty_and_unique_per_type():
    ref = _load()
    for et in ref["event_types"]:
        names = [f["name"] for f in et["fields"]]
        assert all(isinstance(n, str) and n.strip() for n in names), et["name"]
        assert len(names) == len(set(names)), et["name"]
        for f in et["fields"]:
            assert f.get("type") in {"string", "int"}, (et["name"], f["name"])
    names = [f["name"] for f in ref["common_fields"]]
    assert len(names) == len(set(names))


def test_vocabulary_references_are_real_and_common_present_are_known():
    ref = _load()
    vocab = set(yaml.safe_load(VOCAB.read_text(encoding="utf-8"))["fields"])
    common = {f["name"] for f in ref["common_fields"]}
    for f in ref["common_fields"]:
        if f.get("vocabulary"):
            assert f["vocabulary"] in vocab, f["name"]
        for v in (f.get("vocabulary_by_type") or {}).values():
            for vv in ([v] if isinstance(v, str) else v):
                assert vv in vocab, f["name"]
    for et in ref["event_types"]:
        for c in et["common_fields_present"]:
            assert c in common, (et["name"], c)
        for f in et["fields"]:
            if f.get("vocabulary"):
                assert f["vocabulary"] in vocab, (et["name"], f["name"])


def test_actor_image_convention_and_paraphrase_flag():
    ref = _load()
    common = {f["name"]: f for f in ref["common_fields"]}
    by_type = common["ProcessFileFullname"]["vocabulary_by_type"]
    assert by_type["Process"] == "process.image"
    assert by_type["_other_types"] == "actor.image"
    assert common["ProcessUserName"]["vocabulary_by_type"]["Process"] == "user.name"
    for et in ref["event_types"]:
        for f in et["fields"]:
            assert f.get("description_source") in {"paraphrase", "verbatim"}, (et["name"], f["name"])
    conn = next(e for e in ref["event_types"] if e["name"] == "Connection")
    voc = {f["name"]: f["vocabulary"] for f in conn["fields"]}
    assert voc["NetUrlHostname"] == "net.remote_host" and voc["NetUrlPort"] == "net.remote_port"
    assert voc["NetUri"] == "net.url" and voc["NetDstIp"] is None
    mod = next(e for e in ref["event_types"] if e["name"] == "Module")
    assert all(f["vocabulary"] is None for f in mod["fields"])


CONFIRMED_VERBATIM = {"FileName", "FilePath", "RegKeyName", "NetUrlHostname", "NetUrlPort", "NetUri", "WmiQuery",
                      "WmiConsumerText", "InputText", "AmsiContentData", "WinLogonType", "DnsResourceName",
                      "WinTargetUserName", "WinSubjectUserName", "WinStatus", "WinSubStatus", "WinServiceName",
                      "WinTicketEncryptionType"}


MAPPED_TYPES = {"File Create", "File Modify", "File Rename", "File Delete", "Registry Create", "Registry Delete",
                "Registry Modify", "Registry Rename", "Connection", "DNS", "Windows Event Log", "WMI Activity",
                "WMI Consumer Register", "Process Console Input", "AMSI Scan"}


def test_mapped_fields_carry_verbatim_help_text():
    from artemis.versions import load_versions
    v = {v.id: v for v in load_versions(REF.parent)}["kedr_8_0"]
    mapped = {f[len("toString("):-1] if f.startswith("toString(") else f
              for over in [v.fields, *v.field_overrides.values()] for f in over.values()}
    ref = _load()
    common = {f["name"] for f in ref["common_fields"]}
    seen = set()
    for et in ref["event_types"]:
        for f in et["fields"]:
            if et["name"] in MAPPED_TYPES and f["name"] in mapped and f["name"] in CONFIRMED_VERBATIM:
                seen.add(f["name"])
                assert f["description_source"] == "verbatim", (et["name"], f["name"])
    assert {"WinTicketEncryptionType", "WmiQuery", "FileName"} <= seen
    wte = next(f for et in ref["event_types"] for f in et["fields"] if f["name"] == "WinTicketEncryptionType")
    assert wte["note"] == "Encryption type used for Kerberos ticket"
    ws = next(f for et in ref["event_types"] for f in et["fields"] if f["name"] == "WinStatus")
    assert "UNVERIFIED" in ws["mapping_note"]
