from pathlib import Path
from artemis.versions import load_versions, load_vocabulary
C = Path(__file__).parents[1] / "content"

def test_order_and_ids():
    assert [v.id for v in load_versions(C)] == [
        "kata_7_1","kata_7_0","kata_6_1","kata_6_0","kata_5_1","kata_5_0","kedr_8_0",
        "qradar_aql","splunk_spl","elastic_kql","elastic_eql","elastic_esql",
        "sentinel_kql","crowdstrike_cql","cortex_xql","sentinelone_s1ql","defender_xdr_kql"]

def test_fields_are_in_vocabulary():
    fields, kinds = load_vocabulary(C)
    for v in load_versions(C):
        assert set(v.fields) <= fields, v.id
        assert set(v.event_types) <= kinds, v.id

def test_kata71_pins():
    v = {v.id: v for v in load_versions(C)}["kata_7_1"]
    assert v.dialect == "kata7" and v.status == "docs-only"
    assert v.fields["process.command_line"] == "StartupParameters"
    assert v.event_types["file_change"] == "filechange"

def test_kedr8_supported_docs_only_kaspersky():
    v = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    assert (v.supported, v.status, v.group, v.dialect) == (True, "docs-only", "kaspersky", "kedr8")
    assert v.query_template == "SELECT * FROM `events` WHERE {event_filter} AND {conditions}"
    assert v.caveats == ["Escaping follows ClickHouse SQL rules (KEDR Expert 8.0 runs on OSMP/KUMA); "
                         "check one query in your console."]
    assert v.unmapped_reason == ("not collected on KEDR Expert 8.0: event type value not documented — "
                                 "add it in content\\versions\\kedr_8_0.yaml beside the exe")
    fields, kinds = load_vocabulary(C)
    # Ruling K1: the 8.0 help states no EventType value, so every kind ships unmapped (and no filter is built)
    assert set(v.event_types) == kinds and all(x is None for x in v.event_types.values())
    assert set(v.event_filters) == kinds and all(x is None for x in v.event_filters.values())
    assert set(v.field_overrides) <= kinds
    for over in v.field_overrides.values():
        assert set(over) <= fields


def test_kedr8_field_names_come_from_reference():
    import yaml
    ref = yaml.safe_load((C / "kedr8_reference.yaml").read_text(encoding="utf-8"))
    known = {f["name"] for f in ref["common_fields"]}
    for t in ref["event_types"]:
        known |= {f["name"] for f in t["fields"]}
    v = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    used = set(v.fields.values()) | {n for over in v.field_overrides.values() for n in over.values()}
    # toString(<int field>) is the only expression allowed (ILIKE needs a string)
    used = {n[len("toString("):-1] if n.startswith("toString(") and n.endswith(")") else n for n in used}
    assert used and used <= known


def test_kedr8_connection_fields_ruling_k3():
    v = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    net = v.field_overrides["network"]
    assert net["net.remote_host"] == "NetUrlHostname" and net["net.remote_port"] == "toString(NetUrlPort)"
    assert net["net.url"] == "NetUri" and "net.remote_ip" not in net


def test_kedr8_acting_process_fields_are_actor_off_process_start():
    v = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    ps = {**v.fields, **v.field_overrides["process_start"]}
    assert ps["process.image"] == "ProcessFileFullname" and ps["process.command_line"] == "ProcessCmdline"
    assert ps["parent.image"] == "ParentProcessFileFullname"
    for kind, over in v.field_overrides.items():
        if kind == "process_start":
            continue
        full = {**v.fields, **over}
        if kind in ("process_access", "injection"):
            # process.image = the SOURCE process on access/injection kinds (final-fix item 1)
            assert full["process.image"] == "ProcessFileFullname", kind
            assert not any(k.startswith(("process.command", "parent.")) for k in full), kind
        else:
            assert not any(k.startswith(("process.", "parent.")) for k in full), kind
        if kind != "winlog":  # Windows Event Log has no Process* fields (319672)
            assert full["actor.image"] == "ProcessFileFullname", kind
    assert "actor.image" not in {**v.fields, **v.field_overrides.get("winlog", {})}

def test_kedr8_injection_maps_target_cmdline():
    v = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    assert v.field_overrides["injection"]["access.target_command_line"] == "TargetProcessCmdline"


def test_status_values():
    for v in load_versions(C):
        assert v.status in {"verified", "docs-only"}, v.id


import shutil
import pytest


def test_kaspersky_targets_default_group():
    assert all(v.group == "kaspersky" for v in load_versions(C) if v.id.startswith(("kata_", "kedr_")))


def _write(p, text):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _siem(extra=""):
    return ('id: s1\nlabel: S\norder: 1\ndialect: null\nstatus: docs-only\nsupported: true\ngroup: siem\n' + extra)


def test_inherits_copies_fields_and_own_keys_win(tmp_path):
    _write(tmp_path / "versions" / "shared.yaml",
           "fields:\n  process.name: a\n  process.command_line: b\nfield_overrides:\n  file_change:\n    file.path: x\n")
    _write(tmp_path / "versions" / "child.yaml",
           _siem("inherits: shared\nfields:\n  process.name: own\n  host.name: h\n"
                 "event_filters:\n  process_start: e=1\nquery_template: '{event_filter} {conditions}'\n"))
    v = {v.id: v for v in load_versions(tmp_path)}
    assert list(v) == ["s1"]
    assert v["s1"].fields == {"process.name": "own", "process.command_line": "b", "host.name": "h"}
    assert v["s1"].field_overrides == {"file_change": {"file.path": "x"}}


def test_inherits_missing_target_names_both_files(tmp_path):
    _write(tmp_path / "versions" / "child.yaml", _siem("inherits: nope\n"))
    with pytest.raises(ValueError, match=r"child\.yaml.*nope"):
        load_versions(tmp_path)


def test_override_dir_replaces_target_by_id(tmp_path):
    src = (C / "versions" / "kata_7_1.yaml").read_text(encoding="utf-8")
    assert "status: docs-only" in src
    _write(tmp_path / "versions" / "my_kata.yaml", src.replace("status: docs-only", "status: verified"))
    _write(tmp_path / "versions" / "noid.yaml", "fields:\n  a: b\n")
    vs = load_versions(C, tmp_path)
    assert len(vs) == 17
    assert {v.id: v for v in vs}["kata_7_1"].status == "verified"


def test_siem_target_requires_filters_and_template(tmp_path):
    _write(tmp_path / "versions" / "s.yaml", _siem("query_template: '{event_filter} {conditions}'\n"))
    with pytest.raises(ValueError, match="SIEM target needs event_filters and query_template"):
        load_versions(tmp_path)


def test_order_kaspersky_then_siem(tmp_path):
    shutil.copytree(C / "versions", tmp_path / "versions")
    _write(tmp_path / "versions" / "s.yaml",
           _siem("event_filters:\n  process_start: e=1\nquery_template: '{event_filter} {conditions}'\n"))
    ids = [v.id for v in load_versions(tmp_path)]
    assert ids.index("kedr_8_0") < ids.index("s1")


def test_group_must_be_known(tmp_path):
    _write(tmp_path / "versions" / "bad.yaml", _siem().replace("group: siem", "group: cloud"))
    with pytest.raises(ValueError, match=r"bad\.yaml.*group"):
        load_versions(tmp_path)


@pytest.mark.parametrize("template", ["{conditions}", "{event_filter}", "nothing here"])
def test_siem_template_needs_both_placeholders(tmp_path, template):
    _write(tmp_path / "versions" / "t.yaml",
           _siem(f"event_filters:\n  process_start: e=1\nquery_template: '{template}'\n"))
    with pytest.raises(ValueError, match=r"t\.yaml.*\{event_filter\}.*\{conditions\}"):
        load_versions(tmp_path)


# --- override robustness: a bad override file falls back to the bundled file and is reported -------------

from artemis.bundle import build_payload

BAD_OVERRIDES = {
    "bad_yaml": "id: [unclosed\n  : :",
    "non_dict": "- just\n- a list\n",
    "missing_label": "id: splunk_spl\norder: 2\nstatus: docs-only\nsupported: true\n",
    "unknown_dialect": "id: splunk_spl\nlabel: X\norder: 2\nstatus: docs-only\nsupported: true\ndialect: nope\n",
    "bad_group": "id: splunk_spl\nlabel: X\norder: 2\nstatus: docs-only\nsupported: true\ngroup: cloud\n",
    "template_missing_placeholder": ("id: splunk_spl\nlabel: X\norder: 2\nstatus: docs-only\nsupported: true\n"
                                     "group: siem\ndialect: spl\nevent_filters:\n  process_start: e=1\n"
                                     "query_template: 'only {event_filter}'\n"),
    "template_not_string": ("id: splunk_spl\nlabel: X\norder: 2\nstatus: docs-only\nsupported: true\n"
                            "group: siem\ndialect: spl\nevent_filters:\n  process_start: e=1\nquery_template: [1]\n"),
    "bad_inherits": ("id: splunk_spl\nlabel: X\norder: 2\nstatus: docs-only\nsupported: true\n"
                     "inherits: nonexistent\n"),
}


@pytest.mark.parametrize("name", list(BAD_OVERRIDES))
def test_bad_override_falls_back_to_bundled_and_reports(tmp_path, name):
    _write(tmp_path / "versions" / "splunk_sysmon.yaml", BAD_OVERRIDES[name])
    payload, _ = build_payload(C, override=tmp_path)
    ids = {v["id"]: v for v in payload["versions"]}
    assert ids["splunk_spl"]["label"] == "Splunk SIEM (SPL)"  # bundled file used
    assert len(payload["versions"]) == 17
    assert any("splunk_sysmon.yaml" in e for e in payload["errors"]), payload["errors"]


def test_bad_override_does_not_lose_other_good_override(tmp_path):
    _write(tmp_path / "versions" / "splunk_sysmon.yaml", "- nope")
    good = (C / "versions" / "kata_7_1.yaml").read_text(encoding="utf-8").replace("label: ", "label: Custom ", 1)
    _write(tmp_path / "versions" / "kata_7_1.yaml", good)
    payload, _ = build_payload(C, override=tmp_path)
    labels = {v["id"]: v["label"] for v in payload["versions"]}
    assert labels["kata_7_1"].startswith("Custom ") and labels["splunk_spl"] == "Splunk SIEM (SPL)"


def test_bad_override_with_no_bundled_counterpart_is_skipped(tmp_path):
    _write(tmp_path / "versions" / "brand_new.yaml", "id: only\n")
    payload, _ = build_payload(C, override=tmp_path)
    assert len(payload["versions"]) == 17
    assert any("brand_new.yaml" in e for e in payload["errors"])


def test_load_versions_collects_errors_list(tmp_path):
    _write(tmp_path / "versions" / "splunk_sysmon.yaml", "- nope")
    errors = []
    specs = load_versions(C, tmp_path, errors=errors)
    assert len(specs) == 17 and len(errors) == 1 and "splunk_sysmon.yaml" in errors[0]


def test_broken_bundled_file_still_raises(tmp_path):
    shutil.copytree(C / "versions", tmp_path / "versions")
    _write(tmp_path / "versions" / "kata_7_1.yaml", "id: kata_7_1\nlabel: X\norder: 1\nstatus: x\nsupported: true\ndialect: nope\n")
    with pytest.raises(ValueError, match="unknown dialect"):
        load_versions(tmp_path)


def test_override_template_with_stray_braces_renders(tmp_path):
    text = (C / "versions" / "splunk_sysmon.yaml").read_text(encoding="utf-8").replace(
        "query_template: >-\n  index=*", "query_template: >-\n  {literal} index=*")
    _write(tmp_path / "versions" / "splunk_sysmon.yaml", text)
    payload, store = build_payload(C, override=tmp_path)
    cards = store.get_cards("splunk_spl", "T1059.001")
    assert cards and cards[0]["query"].startswith("{literal} index=*")


def _override_with(tmp_path, name, text):
    vdir = tmp_path / "versions"
    vdir.mkdir(exist_ok=True)
    (vdir / name).write_text(text, encoding="utf-8")
    return tmp_path


def test_override_without_id_falls_back_to_bundled(tmp_path):
    errs = []
    vs = load_versions(C, _override_with(tmp_path, "kata_7_1.yaml", "label: x\n"), errors=errs)
    assert "kata_7_1" in {v.id for v in vs} and len(vs) == 17
    assert any("kata_7_1.yaml" in e and "id" in e for e in errs)


def test_empty_override_falls_back_to_bundled(tmp_path):
    errs = []
    vs = load_versions(C, _override_with(tmp_path, "kata_7_1.yaml", ""), errors=errs)
    assert "kata_7_1" in {v.id for v in vs} and errs


def test_override_supported_without_dialect_rejected(tmp_path):
    body = "id: kata_7_1\nlabel: KATA 7.1\norder: 1\nstatus: docs-only\nsupported: true\ngroup: kaspersky\n"
    errs = []
    vs = load_versions(C, _override_with(tmp_path, "kata_7_1.yaml", body), errors=errs)
    assert {v.id: v for v in vs}["kata_7_1"].dialect == "kata7"
    assert any("dialect" in e for e in errs)


def test_override_non_int_order_rejected(tmp_path):
    body = "id: kata_7_1\nlabel: KATA 7.1\norder: abc\nstatus: docs-only\nsupported: true\ndialect: kata7\n"
    errs = []
    vs = load_versions(C, _override_with(tmp_path, "kata_7_1.yaml", body), errors=errs)
    assert len(vs) == 17 and any("order" in e for e in errs)


def _kedr8_override(tmp_path, event_types_yaml):
    src = (C / "versions" / "kedr_8_0.yaml").read_text(encoding="utf-8")
    head, _, rest = src.partition("event_types:\n")
    # drop the shipped event_types block (indented lines) and put ours in its place
    lines = rest.splitlines()
    i = 0
    while i < len(lines) and (lines[i].startswith(" ") or not lines[i].strip()):
        i += 1
    _write(tmp_path / "versions" / "kedr_8_0.yaml", head + "event_types:\n" + event_types_yaml + "\n".join(lines[i:]) + "\n")


def test_kedr8_override_supplies_event_type_values(tmp_path):
    _kedr8_override(tmp_path, "  process_start: TEST Process\n  pipe: [TEST Pipe Create, \"TEST O'Pipe\"]\n")
    errors = []
    v = {v.id: v for v in load_versions(C, override=tmp_path, errors=errors)}["kedr_8_0"]
    assert errors == []
    assert v.event_filters["process_start"] == "EventType = 'TEST Process'"
    assert v.event_filters["pipe"] == "EventType IN ('TEST Pipe Create', 'TEST O\\'Pipe')"
    assert v.event_filters.get("dns") is None


@pytest.mark.parametrize("bad", ["  pipe: []\n", "  pipe: ['']\n", "  pipe: [1, 2]\n", "  pipe: {a: b}\n",
                                 "  pipe: ''\n"])
def test_kedr8_bad_event_type_value_falls_back_to_bundled(tmp_path, bad):
    _kedr8_override(tmp_path, bad)
    errors = []
    v = {v.id: v for v in load_versions(C, override=tmp_path, errors=errors)}["kedr_8_0"]
    assert len(errors) == 1 and "kedr_8_0.yaml" in errors[0] and "event_types" in errors[0]
    assert v.event_filters["pipe"] is None and v.supported


def test_kaspersky_template_needs_placeholders_and_filter_dialect(tmp_path):
    base = ("id: k\nlabel: K\norder: 1\nstatus: docs-only\nsupported: true\n"
            "event_types:\n  process_start: x\n")
    _write(tmp_path / "versions" / "k.yaml", base + "dialect: kedr8\nquery_template: 'SELECT {conditions}'\n")
    with pytest.raises(ValueError, match="event_filter"):
        load_versions(tmp_path)
    _write(tmp_path / "versions" / "k.yaml", base + "dialect: kata7\nquery_template: '{event_filter} {conditions}'\n")
    with pytest.raises(ValueError, match="kata7"):
        load_versions(tmp_path)
    _write(tmp_path / "versions" / "k.yaml", base + "dialect: kedr8\nquery_template: '{event_filter} {conditions}'\n"
           "event_filters:\n  process_start: raw\n")
    with pytest.raises(ValueError, match="event_filters"):
        load_versions(tmp_path)


KEDR8_KIND_TYPES = {  # Artemis kind -> 8.0 event types (display names in content/kedr8_reference.yaml)
    "process_start": ["Process"],
    "file_change": ["File Create", "File Modify", "File Rename", "File Delete"],
    "registry": ["Registry Create", "Registry Delete", "Registry Modify", "Registry Rename"],
    "network": ["Connection"], "dns": ["DNS"], "winlog": ["Windows Event Log"],
    "process_access": ["Process Access"], "injection": ["Code Injection"],
    "wmi": ["WMI Activity", "WMI Consumer Register"], "pipe": ["Pipe Create", "Pipe Connect"],
    "console_input": ["Process Console Input"], "script_scan": ["AMSI Scan"],
}


def test_kedr8_mappings_agree_with_reference():
    """Every (vocabulary field -> 8.0 field) the target uses for a kind is one the reference records for at
    least one of that kind's event types, and the common field is present on it."""
    import yaml
    ref = yaml.safe_load((C / "kedr8_reference.yaml").read_text(encoding="utf-8"))
    common = {f["name"]: f for f in ref["common_fields"]}
    types = {t["name"]: t for t in ref["event_types"]}
    v = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    for kind, names in KEDR8_KIND_TYPES.items():
        allowed = set()
        for n in names:
            t = types[n]
            allowed |= {(f["vocabulary"], f["name"]) for f in t["fields"] if f.get("vocabulary")}
            for cname in t["common_fields_present"]:
                c = common[cname]
                by = c.get("vocabulary_by_type") or {}
                voc = by.get(n) or by.get("_other_types") or c.get("vocabulary")
                for vv in ([voc] if isinstance(voc, str) else (voc or [])):
                    allowed.add((vv, cname))
        for voc, f in {**v.fields, **v.field_overrides.get(kind, {})}.items():
            f = f[len("toString("):-1] if f.startswith("toString(") else f
            assert (voc, f) in allowed, (kind, voc, f)


def test_kedr8_int_fields_wrapped_in_tostring_string_fields_not():
    import yaml
    ref = yaml.safe_load((C / "kedr8_reference.yaml").read_text(encoding="utf-8"))
    types = {}
    for f in ref["common_fields"] + [f for t in ref["event_types"] for f in t["fields"]]:
        types.setdefault(f["name"], set()).add(f["type"])
    v = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    for kind, over in [("*", v.fields)] + list(v.field_overrides.items()):
        for voc, f in over.items():
            wrapped = f.startswith("toString(") and f.endswith(")")
            name = f[len("toString("):-1] if wrapped else f
            assert types[name] in ({"int"}, {"string"}), (kind, name, types[name])
            assert wrapped == (types[name] == {"int"}), (kind, voc, f)
    assert v.field_overrides["winlog"]["winlog.event_id"] == "toString(SystemLogEventId)"


def test_kedr8_partial_override_merges_onto_bundled(tmp_path):
    _write(tmp_path / "versions" / "kedr_8_0.yaml",
           "id: kedr_8_0\nevent_types:\n  process_start: TEST Process\n  pipe: [TEST A, TEST B]\n")
    errors = []
    v = {v.id: v for v in load_versions(C, override=tmp_path, errors=errors)}["kedr_8_0"]
    bundled = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    assert errors == []
    assert v.event_filters["process_start"] == "EventType = 'TEST Process'"
    assert v.event_filters["pipe"] == "EventType IN ('TEST A', 'TEST B')"
    assert v.event_filters["dns"] is None and set(v.event_types) == set(bundled.event_types)
    assert (v.fields, v.field_overrides, v.query_template, v.caveats, v.label, v.unmapped_reason) == (
        bundled.fields, bundled.field_overrides, bundled.query_template, bundled.caveats, bundled.label,
        bundled.unmapped_reason)


def test_kedr8_partial_override_appends_caveats(tmp_path):
    _write(tmp_path / "versions" / "kedr_8_0.yaml",
           "id: kedr_8_0\nevent_types:\n  dns: TEST DNS\ncaveats:\n  - mine\n")
    bundled = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    v = {v.id: v for v in load_versions(C, override=tmp_path)}["kedr_8_0"]
    assert v.caveats == bundled.caveats + ["mine"] and v.event_filters["dns"] == "EventType = 'TEST DNS'"


def test_kedr8_partial_override_empty_caveats_keeps_bundled(tmp_path):
    _write(tmp_path / "versions" / "kedr_8_0.yaml", "id: kedr_8_0\nevent_types:\n  dns: TEST DNS\ncaveats: []\n")
    bundled = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    v = {v.id: v for v in load_versions(C, override=tmp_path)}["kedr_8_0"]
    assert v.caveats == bundled.caveats and v.caveats


def test_kedr8_partial_override_string_caveats_rejected(tmp_path):
    _write(tmp_path / "versions" / "kedr_8_0.yaml",
           "id: kedr_8_0\nevent_types:\n  dns: TEST DNS\ncaveats: just a string\n")
    errors = []
    bundled = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    v = {v.id: v for v in load_versions(C, override=tmp_path, errors=errors)}["kedr_8_0"]
    assert len(errors) == 1 and "caveats must be a list of strings" in errors[0]
    assert errors[0].count("kedr_8_0.yaml") == 1  # no duplicated file prefix
    assert v.caveats == bundled.caveats and v.event_filters.get("dns") is None


def test_full_override_string_caveats_falls_back(tmp_path):
    src = (C / "versions" / "kedr_8_0.yaml").read_text(encoding="utf-8")
    _write(tmp_path / "versions" / "kedr_8_0.yaml", src.replace("caveats:\n  - ", "caveats: ", 1))
    errors = []
    bundled = {v.id: v for v in load_versions(C)}["kedr_8_0"]
    v = {v.id: v for v in load_versions(C, override=tmp_path, errors=errors)}["kedr_8_0"]
    assert errors and "caveats must be a list of strings" in errors[0] and v.caveats == bundled.caveats


def test_kedr8_partial_override_unknown_kind_falls_back(tmp_path):
    _write(tmp_path / "versions" / "kedr_8_0.yaml", "id: kedr_8_0\nevent_types:\n  no_such_kind: X\n")
    errors = []
    v = {v.id: v for v in load_versions(C, override=tmp_path, errors=errors)}["kedr_8_0"]
    assert len(errors) == 1 and "kedr_8_0.yaml" in errors[0] and "no_such_kind" in errors[0]
    assert "bundled file used" in errors[0] and v.event_filters.get("no_such_kind") is None
    assert errors[0].count("kedr_8_0.yaml") == 1


def test_kedr8_full_override_unchanged(tmp_path):
    _kedr8_override(tmp_path, "  process_start: TEST Process\n")
    src = (tmp_path / "versions" / "kedr_8_0.yaml").read_text(encoding="utf-8")
    _write(tmp_path / "versions" / "kedr_8_0.yaml", src.replace("    dns.query: DnsResourceName\n", ""))
    v = {v.id: v for v in load_versions(C, override=tmp_path)}["kedr_8_0"]
    assert v.event_filters["process_start"] == "EventType = 'TEST Process'" and v.event_filters.get("pipe") is None
    assert "dns.query" not in v.field_overrides["dns"]  # a full file is taken as is
