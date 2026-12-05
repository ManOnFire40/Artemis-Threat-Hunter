import os
from pathlib import Path

import pytest
import yaml

from artemis import myhunts
from artemis.compiler import compile_card
from artemis.myhunts import (data_dir, delete_hunt, export_hunts, import_hunts,
                             load_my_hunts, save_hunt)
from artemis.store import CardStore
from artemis.versions import load_versions, load_vocabulary

CONTENT = Path(__file__).resolve().parent.parent / "content"
VERSIONS = {v.id: v for v in load_versions(CONTENT)}
VOCAB, KINDS = load_vocabulary(CONTENT)
TARGETS = set(VERSIONS)

NASTY = 'a "q" \\ b | c\nline2 é  \r\n  trailing   \n\tTab\n'


def raw_hunt(**kw):
    h = {"technique_id": "T1059.001", "title": "Mine", "description": "d",
         "false_positives": "fp", "mode": "raw",
         "raw_queries": {"splunk_spl": NASTY, "kata_7_1": "EventType == 'x'"}}
    h.update(kw)
    return h


def build_hunt(**kw):
    h = {"technique_id": "T1059.001", "title": "Built", "description": "d",
         "false_positives": "fp", "mode": "build", "event": "process_start",
         "detection": {"sel": {"process.command_line|contains": ["-enc", "iex"]},
                       "condition": "sel"}}
    h.update(kw)
    return h


def save(d, h):
    return save_hunt(d, h, vocabulary=VOCAB, event_kinds=KINDS, known_targets=TARGETS)


def load(d):
    return load_my_hunts(d, VOCAB, KINDS)


def test_raw_round_trip_exact(tmp_path):
    saved = save(tmp_path, raw_hunt())
    assert saved["hunt_id"] and saved["created"].endswith("Z") and saved["modified"]
    techs, errors = load(tmp_path)
    assert errors == []
    det = techs[0].detections[0]
    assert det.source == "mine" and det.hunt_id == saved["hunt_id"]
    card = compile_card(det, "T1059.001", VERSIONS["splunk_spl"])
    assert card.query == NASTY
    assert card.notes == ["Your query — not checked by Artemis"]
    assert card.mode == "raw" and card.hunt_id == saved["hunt_id"]
    assert compile_card(det, "T1059.001", VERSIONS["kata_7_1"]).query == "EventType == 'x'"


def test_raw_missing_target_returns_none(tmp_path):
    save(tmp_path, raw_hunt())
    det = load(tmp_path)[0][0].detections[0]
    assert compile_card(det, "T1059.001", VERSIONS["qradar_aql"] if "qradar_aql" in VERSIONS
                        else VERSIONS["elastic_kql"]) is None


@pytest.mark.parametrize("text", ["x\n", "  lead", "a: b", "- x", "#c", "'q'", "é x",
                                  "tab\there", "x\r", "null", "123", "{a}", "x \n y \n"])
def test_raw_text_variants_round_trip(tmp_path, text):
    save(tmp_path, raw_hunt(raw_queries={"splunk_spl": text}))
    det = load(tmp_path)[0][0].detections[0]
    assert det.raw_queries["splunk_spl"] == text


def test_build_hunt_compiles(tmp_path):
    save(tmp_path, build_hunt())
    techs, errors = load(tmp_path)
    assert errors == []
    det = techs[0].detections[0]
    card = compile_card(det, "T1059.001", VERSIONS["splunk_spl"])
    assert card.query and "-enc" in card.query and card.mode == "build" and card.source == "mine"


def test_cardstore_skips_none(tmp_path):
    save(tmp_path, raw_hunt(raw_queries={"splunk_spl": "x"}))
    techs, _ = load(tmp_path)
    store = CardStore(techs, list(VERSIONS.values()))
    assert len(store.get_cards("splunk_spl", "T1059.001")) == 1
    assert store.get_cards("kata_7_1", "T1059.001") == []


def test_corrupt_file_and_bad_hunt(tmp_path):
    save(tmp_path, raw_hunt())
    (tmp_path / "T1003.yaml").write_text("hunts: [\n  : bad", encoding="utf-8")
    (tmp_path / "T1204.yaml").write_text(yaml.safe_dump({"hunts": [
        {"hunt_id": "bad1", "technique_id": "T1204", "title": "x", "mode": "weird"},
        {"hunt_id": "good2", "technique_id": "T1204", "title": "ok", "mode": "raw",
         "raw_queries": {"splunk_spl": "q"}}]}), encoding="utf-8")
    techs, errors = load(tmp_path)
    assert len(errors) == 2
    assert any("T1003.yaml" in e for e in errors) and any("T1204.yaml" in e and "bad1" in e for e in errors)
    ids = {d.hunt_id for t in techs for d in t.detections}
    assert "good2" in ids and len(ids) == 2


def test_duplicate_hunt_id(tmp_path):
    h = save(tmp_path, raw_hunt())
    (tmp_path / "T1204.yaml").write_text(yaml.safe_dump({"hunts": [
        {"hunt_id": h["hunt_id"], "technique_id": "T1204", "title": "dup", "mode": "raw",
         "raw_queries": {"splunk_spl": "q"}}]}), encoding="utf-8")
    techs, errors = load(tmp_path)
    assert len(errors) == 1 and "duplicate" in errors[0]
    assert sum(len(t.detections) for t in techs) == 1


@pytest.mark.parametrize("patch,msg", [
    ({"technique_id": "T12"}, "technique"),
    ({"technique_id": "t1059.001"}, "technique"),
    ({"title": "  "}, "title"),
    ({"raw_queries": {"nope": "q"}}, "target"),
    ({"raw_queries": {"splunk_spl": "  "}}, "query"),
    ({"mode": "x"}, "mode"),
])
def test_raw_validation(tmp_path, patch, msg):
    with pytest.raises(ValueError, match=msg):
        save(tmp_path, raw_hunt(**patch))
    assert list(tmp_path.iterdir()) == []


def test_build_validation(tmp_path):
    with pytest.raises(ValueError, match="field"):
        save(tmp_path, build_hunt(detection={"sel": {"bogus.field": "x"}, "condition": "sel"}))
    with pytest.raises(ValueError, match="condition"):
        save(tmp_path, build_hunt(detection={"sel": {"file.name": "x"}}))
    with pytest.raises(ValueError, match="event"):
        save(tmp_path, build_hunt(event="nope"))


def test_resave_keeps_id_and_created(tmp_path):
    a = save(tmp_path, raw_hunt())
    b = save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], created=a["created"], title="New"))
    assert b["hunt_id"] == a["hunt_id"] and b["created"] == a["created"]
    techs, _ = load(tmp_path)
    assert [d.title for t in techs for d in t.detections] == ["New"]


def test_technique_change_moves_hunt(tmp_path):
    a = save(tmp_path, raw_hunt())
    save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], technique_id="T1003"))
    assert [p.name for p in tmp_path.glob("*.yaml")] == ["T1003.yaml"]


def test_delete(tmp_path):
    a = save(tmp_path, raw_hunt())
    b = save(tmp_path, raw_hunt(title="two"))
    assert delete_hunt(tmp_path, a["hunt_id"]) is True
    assert delete_hunt(tmp_path, a["hunt_id"]) is False
    assert [d.hunt_id for t in load(tmp_path)[0] for d in t.detections] == [b["hunt_id"]]
    delete_hunt(tmp_path, b["hunt_id"])
    assert list(tmp_path.glob("*.yaml")) == []


def test_no_tmp_left(tmp_path):
    save(tmp_path, raw_hunt())
    save(tmp_path, build_hunt())
    assert [p for p in tmp_path.iterdir() if p.suffix == ".tmp" or ".tmp" in p.name] == []


def test_data_dir_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path / "dd"))
    d = data_dir()
    assert d == tmp_path / "dd" and (d / "my-hunts").is_dir() and (d / "my-yara").is_dir()


def test_data_dir_fallbacks(tmp_path, monkeypatch):
    monkeypatch.delenv("ARTEMIS_DATA_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    assert data_dir() == tmp_path / "lad" / "ArtemisThreatHunter"
    monkeypatch.delenv("LOCALAPPDATA")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    assert data_dir() == tmp_path / "home" / ".artemis-threat-hunter"


def test_export_import(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir(); dst.mkdir()
    a = save(src, raw_hunt())
    b = save(src, build_hunt(technique_id="T1003"))
    out = tmp_path / "x.artemis-hunts.yaml"
    assert export_hunts(src, out) == 2
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert doc["format"] == "artemis-hunts/1" and doc["yara"] == [] and len(doc["hunts"]) == 2
    res = import_hunts(dst, out, "keep_both")
    assert res == {"imported": 2, "duplicates": [], "errors": []}
    # second import: duplicates
    res = import_hunts(dst, out, "keep_both")
    assert res["imported"] == 2 and sorted(res["duplicates"]) == sorted([a["hunt_id"], b["hunt_id"]])
    ids = [d.hunt_id for t in load(dst)[0] for d in t.detections]
    assert len(ids) == 4 and len(set(ids)) == 4
    # exact text survived
    raws = [d.raw_queries["splunk_spl"] for t in load(dst)[0] for d in t.detections if d.raw_queries]
    assert raws == [NASTY, NASTY]
    res = import_hunts(dst, out, "skip")
    assert res["imported"] == 0 and len(res["duplicates"]) == 2
    assert sum(len(t.detections) for t in load(dst)[0]) == 4
    # replace
    edited = yaml.safe_load(out.read_text(encoding="utf-8"))
    edited["hunts"][0]["title"] = "Replaced"
    out.write_text(yaml.safe_dump(edited), encoding="utf-8")
    res = import_hunts(dst, out, "replace")
    assert res["imported"] == 2
    titles = [d.title for t in load(dst)[0] for d in t.detections]
    assert "Replaced" in titles and len(titles) == 4


def test_import_errors_and_bad_mode(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("not: [valid", encoding="utf-8")
    res = import_hunts(tmp_path, bad, "keep_both")
    assert res["imported"] == 0 and res["errors"]
    wrong = tmp_path / "w.yaml"
    wrong.write_text(yaml.safe_dump({"format": "other/9", "hunts": []}), encoding="utf-8")
    assert import_hunts(tmp_path, wrong, "skip")["errors"]
    with pytest.raises(ValueError):
        import_hunts(tmp_path, wrong, "overwrite")
    good = tmp_path / "g.yaml"
    good.write_text(yaml.safe_dump({"format": "artemis-hunts/1", "hunts": [
        {"technique_id": "bad", "title": "x", "mode": "raw", "raw_queries": {"splunk_spl": "q"}},
        {"technique_id": "T1003", "title": "x", "mode": "raw", "raw_queries": {"splunk_spl": "q"}}]}),
        encoding="utf-8")
    res = import_hunts(tmp_path / "d", good, "keep_both")
    assert res["imported"] == 1 and len(res["errors"]) == 1


def test_technique_id_trailing_newline_rejected(tmp_path):
    with pytest.raises(ValueError, match="technique"):
        save(tmp_path, raw_hunt(technique_id="T1059\n"))
    assert list(tmp_path.iterdir()) == []


def test_move_into_corrupt_file_keeps_hunt(tmp_path):
    a = save(tmp_path, raw_hunt())
    (tmp_path / "T1003.yaml").write_text("hunts: [\n  : bad", encoding="utf-8")
    with pytest.raises(ValueError):
        save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], technique_id="T1003"))
    assert [d.hunt_id for t in load(tmp_path)[0] for d in t.detections] == [a["hunt_id"]]


def test_import_flags_ids_in_corrupt_files(tmp_path):
    src, dst = tmp_path / "s", tmp_path / "d"
    src.mkdir(); dst.mkdir()
    a = save(src, raw_hunt())
    out = tmp_path / "o.yaml"
    export_hunts(src, out)
    (dst / "T1059.001.yaml").write_text(f"hunts: [\n  hunt_id: {a['hunt_id']} : bad", encoding="utf-8")
    res = import_hunts(dst, out, "keep_both")
    # a clash with an unreadable file is an error, not a duplicate (final review item 15)
    assert res["imported"] == 0 and res["duplicates"] == [] and res["errors"]
    assert "unreadable file T1059.001.yaml" in res["errors"][0]


def test_misfiled_hunt_loads_under_declared_id_with_warning(tmp_path):
    (tmp_path / "T1003.yaml").write_text(yaml.safe_dump({"hunts": [
        {"hunt_id": "h1", "technique_id": "T1204", "title": "x", "mode": "raw",
         "raw_queries": {"splunk_spl": "q"}}]}), encoding="utf-8")
    techs, errors = load(tmp_path)
    assert [t.id for t in techs] == ["T1204"] and len(errors) == 1 and "T1003" in errors[0]


def test_empty_vocabulary_not_replaced_by_default(tmp_path):
    with pytest.raises(ValueError, match="field"):
        save_hunt(tmp_path, build_hunt(), vocabulary=set(), event_kinds=KINDS, known_targets=TARGETS)


def _crash_second_write(monkeypatch):
    real, calls = myhunts._write_file, []

    def flaky(d, t, h):
        calls.append(t)
        if len(calls) == 2:
            raise OSError("crash")
        return real(d, t, h)
    monkeypatch.setattr(myhunts, "_write_file", flaky)
    return real


def _ids(d):
    return [d_.hunt_id for t in load(d)[0] for d_ in t.detections]


def test_crash_between_writes_then_resave_heals(tmp_path, monkeypatch):
    a = save(tmp_path, raw_hunt())
    real = _crash_second_write(monkeypatch)
    with pytest.raises(OSError):
        save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], technique_id="T1003", title="Moved"))
    monkeypatch.setattr(myhunts, "_write_file", real)
    assert len(list(tmp_path.glob("*.yaml"))) == 2  # both copies present
    save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], technique_id="T1003", title="Moved"))
    assert [p.name for p in tmp_path.glob("*.yaml")] == ["T1003.yaml"]
    assert _ids(tmp_path) == [a["hunt_id"]]


def test_crash_between_writes_then_delete_removes_all(tmp_path, monkeypatch):
    a = save(tmp_path, raw_hunt())
    real = _crash_second_write(monkeypatch)
    with pytest.raises(OSError):
        save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], technique_id="T1003"))
    monkeypatch.setattr(myhunts, "_write_file", real)
    assert delete_hunt(tmp_path, a["hunt_id"]) is True
    assert _ids(tmp_path) == [] and list(tmp_path.glob("*.yaml")) == []


def test_import_id_match_is_exact_token(tmp_path):
    src, dst = tmp_path / "s", tmp_path / "d"
    src.mkdir(); dst.mkdir()
    a = save(src, raw_hunt())
    out = tmp_path / "o.yaml"
    export_hunts(src, out)
    (dst / "T1059.001.yaml").write_text(f"hunts: [\n  hunt_id: {a['hunt_id']}ff : bad", encoding="utf-8")
    res = import_hunts(dst, out, "keep_both")
    assert res["duplicates"] == [] and res["imported"] == 0  # corrupt destination still refuses, but no false dup


def test_save_refuses_id_only_in_corrupt_file(tmp_path):
    (tmp_path / "T1003.yaml").write_text("hunts: [\n  hunt_id: abc123 : bad", encoding="utf-8")
    with pytest.raises(ValueError, match="unreadable"):
        save(tmp_path, raw_hunt(hunt_id="abc123"))
    assert [p.name for p in tmp_path.glob("*.yaml")] == ["T1003.yaml"]


def test_duplicate_message_names_kept_file(tmp_path):
    h = save(tmp_path, raw_hunt())
    (tmp_path / "T1204.yaml").write_text(yaml.safe_dump({"hunts": [
        {"hunt_id": h["hunt_id"], "technique_id": "T1204", "title": "d", "mode": "raw",
         "raw_queries": {"splunk_spl": "q"}}]}), encoding="utf-8")
    assert "T1059.001.yaml" in load(tmp_path)[1][0]


def test_unicode_digits_rejected_and_empty_sets_respected(tmp_path):
    with pytest.raises(ValueError, match="technique"):
        save(tmp_path, raw_hunt(technique_id="T١٢٣٤"))
    with pytest.raises(ValueError, match="event"):
        save_hunt(tmp_path, build_hunt(), vocabulary=VOCAB, event_kinds=set(), known_targets=TARGETS)
    with pytest.raises(ValueError, match="target"):
        save_hunt(tmp_path, raw_hunt(), vocabulary=VOCAB, event_kinds=KINDS, known_targets=set())


def _raw_entry(hid, tech, title, modified):
    return {"hunt_id": hid, "technique_id": tech, "title": title, "mode": "raw",
            "raw_queries": {"splunk_spl": "q"}, "modified": modified}


def test_same_file_duplicates_healed_on_resave(tmp_path):
    a = save(tmp_path, raw_hunt())
    path = tmp_path / "T1059.001.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["hunts"].append(dict(doc["hunts"][0], title="stale"))
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], title="fresh"))
    hunts = yaml.safe_load(path.read_text(encoding="utf-8"))["hunts"]
    assert [h["title"] for h in hunts] == ["fresh"]
    out = tmp_path / "e.yaml"
    assert export_hunts(tmp_path, out) == 1


def test_load_prefers_newest_modified_copy(tmp_path):
    (tmp_path / "T1003.yaml").write_text(yaml.safe_dump({"hunts": [
        _raw_entry("h1", "T1003", "stale", "2026-01-01T00:00:00Z")]}), encoding="utf-8")
    (tmp_path / "T1059.001.yaml").write_text(yaml.safe_dump({"hunts": [
        _raw_entry("h1", "T1059.001", "newer", "2026-02-01T00:00:00Z")]}), encoding="utf-8")
    techs, errors = load(tmp_path)
    assert [(t.id, d.title) for t in techs for d in t.detections] == [("T1059.001", "newer")]
    assert len(errors) == 1 and "T1003.yaml" in errors[0] and "T1059.001.yaml" in errors[0]


def test_resave_uses_newest_copy_created(tmp_path):
    for stem, created, mod in (("T1003", "c-old", "2026-01-01T00:00:00Z"),
                               ("T1059.001", "c-new", "2026-02-01T00:00:00Z")):
        e = _raw_entry("h1", stem, "t", mod)
        e["created"] = created
        (tmp_path / f"{stem}.yaml").write_text(yaml.safe_dump({"hunts": [e]}), encoding="utf-8")
    saved = save(tmp_path, {k: v for k, v in raw_hunt(hunt_id="h1").items() if k != "created"})
    assert saved["created"] == "c-new"


def test_delete_report_names_corrupt_copies(tmp_path):
    a = save(tmp_path, raw_hunt())
    (tmp_path / "T1003.yaml").write_text(f"hunts: [\n  hunt_id: {a['hunt_id']} : bad", encoding="utf-8")
    rep = myhunts.delete_hunt_report(tmp_path, a["hunt_id"])
    assert rep == {"deleted": True, "unreadable": ["T1003.yaml"]}


def test_import_exact_token_clash_in_corrupt_file(tmp_path):
    src, dst = tmp_path / "s", tmp_path / "d"
    src.mkdir(); dst.mkdir()
    a = save(src, raw_hunt())
    out = tmp_path / "o.yaml"
    export_hunts(src, out)
    (dst / "T1003.yaml").write_text(f"hunts: [\n  hunt_id: {a['hunt_id']} : bad", encoding="utf-8")
    res = import_hunts(dst, out, "keep_both")
    assert res["duplicates"] == [] and res["imported"] == 0 and res["errors"]


def test_crash_at_destination_write_keeps_old_copy(tmp_path, monkeypatch):
    a = save(tmp_path, raw_hunt())
    real = myhunts._write_file

    def boom(*args):
        raise OSError("crash")
    monkeypatch.setattr(myhunts, "_write_file", boom)
    with pytest.raises(OSError):
        save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], technique_id="T1003"))
    monkeypatch.setattr(myhunts, "_write_file", real)
    assert [p.name for p in tmp_path.glob("*.yaml")] == ["T1059.001.yaml"]
    assert _ids(tmp_path) == [a["hunt_id"]]


# ---------------------------------------------------------------- round 4: one winner everywhere

def _write_hunts(d, stem, *entries):
    (d / f"{stem}.yaml").write_text(yaml.safe_dump({"hunts": list(entries)}), encoding="utf-8")


def _loaded(d):
    return [(t.id, x.title) for t in load(d)[0] for x in t.detections]


def _file_titles(d, stem):
    return [h["title"] for h in yaml.safe_load((d / f"{stem}.yaml").read_text(encoding="utf-8"))["hunts"]]


def test_export_has_one_copy_per_id_the_load_winner(tmp_path):
    _write_hunts(tmp_path, "T1003", _raw_entry("h1", "T1003", "stale", "2026-01-01T00:00:00Z"))
    _write_hunts(tmp_path, "T1059.001", _raw_entry("h1", "T1059.001", "newer", "2026-02-01T00:00:00Z"))
    out = tmp_path / "e.yaml"
    assert export_hunts(tmp_path, out) == 1
    hunts = yaml.safe_load(out.read_text(encoding="utf-8"))["hunts"]
    assert [(h["hunt_id"], h["title"]) for h in hunts] == [("h1", "newer")]
    dst = tmp_path / "dst"
    dst.mkdir()
    import_hunts(dst, out, "keep_both", vocabulary=VOCAB, event_kinds=KINDS, known_targets=TARGETS)
    assert [t for _, t in _loaded(dst)] == ["newer"]


def test_unquoted_datetime_modified_is_compared_and_coerced(tmp_path):
    _write_hunts(tmp_path, "T1003", _raw_entry("h1", "T1003", "stale", "2026-01-01T00:00:00Z"))
    (tmp_path / "T1059.001.yaml").write_text(
        "hunts:\n- hunt_id: h1\n  technique_id: T1059.001\n  title: newer\n  mode: raw\n"
        "  raw_queries: {splunk_spl: q}\n  created: 2025-12-01\n  modified: 2026-02-01 10:00:00Z\n",
        encoding="utf-8")
    assert _loaded(tmp_path) == [("T1059.001", "newer")]
    det = load(tmp_path)[0][0].detections[0]
    assert isinstance(det.modified, str) and isinstance(det.created, str)


@pytest.mark.parametrize("old,new", [
    ("2026-02-01T09:00:00Z", "2026-02-01 10:00:00Z"),        # space separator beats 'T' in string order
    ("2026-02-01T10:00:00Z", "2026-02-01T08:00:00-03:00"),   # offsets are converted to UTC
    ("zzz", "2026-02-01T09:00:00Z"),                         # junk is oldest
    (None, "2000-01-01T00:00:00Z"),                          # missing is oldest
    ("2026-02-01T10:00:00.100000Z", "2026-02-01T10:00:00.200000Z"),  # sub-second precision
])
def test_newest_modified_wins_whatever_the_file_order(tmp_path, old, new):
    for first, second in ((old, new), (new, old)):
        for p in tmp_path.glob("*.yaml"):
            p.unlink()
        _write_hunts(tmp_path, "T1003", _raw_entry("h1", "T1003", "a" if first == new else "b", first))
        _write_hunts(tmp_path, "T1059.001", _raw_entry("h1", "T1059.001", "a" if second == new else "b", second))
        assert [t for _, t in _loaded(tmp_path)] == ["a"]


def test_save_of_stale_loaded_copy_refused_and_newer_kept(tmp_path):
    _write_hunts(tmp_path, "T1003", _raw_entry("h1", "T1003", "stale", "2026-01-01T00:00:00Z"))
    _write_hunts(tmp_path, "T1059.001", _raw_entry("h1", "T1059.001", "newer", "2026-02-01T00:00:00Z"))
    stale = _raw_entry("h1", "T1003", "edited stale", "2026-01-01T00:00:00Z")
    with pytest.raises(ValueError, match="newer"):
        save(tmp_path, stale)
    assert _file_titles(tmp_path, "T1059.001") == ["newer"] and _file_titles(tmp_path, "T1003") == ["stale"]


def test_save_never_deletes_copy_without_modified(tmp_path):
    _write_hunts(tmp_path, "T1003", _raw_entry("h1", "T1003", "stamped", "2026-01-01T00:00:00Z"))
    _write_hunts(tmp_path, "T1059.001", _raw_entry("h1", "T1059.001", "unstamped", None))
    assert _loaded(tmp_path) == [("T1003", "stamped")]
    save(tmp_path, _raw_entry("h1", "T1003", "stamped edit", "2026-01-01T00:00:00Z"))
    assert _file_titles(tmp_path, "T1059.001") == ["unstamped"]
    assert _loaded(tmp_path) == [("T1003", "stamped edit")]


def test_save_never_deletes_copy_that_fails_validation(tmp_path):
    bad = dict(_raw_entry("h1", "T1003", "newest but broken", "2026-03-01T00:00:00Z"), mode="oops")
    _write_hunts(tmp_path, "T1003", bad)
    same_file_bad = dict(_raw_entry("h1", "T1059.001", "broken twin", "2026-03-01T00:00:00Z"),
                         raw_queries={"splunk_spl": 5})
    _write_hunts(tmp_path, "T1059.001", _raw_entry("h1", "T1059.001", "valid", "2026-01-01T00:00:00Z"),
                 same_file_bad)
    techs, errors = load(tmp_path)
    assert _loaded(tmp_path) == [("T1059.001", "valid")] and len(errors) == 2
    save(tmp_path, _raw_entry("h1", "T1059.001", "valid edit", "2026-01-01T00:00:00Z"))
    assert _file_titles(tmp_path, "T1003") == ["newest but broken"]
    assert sorted(_file_titles(tmp_path, "T1059.001")) == ["broken twin", "valid edit"]
    assert _loaded(tmp_path) == [("T1059.001", "valid edit")]


def test_modified_has_microseconds_and_always_increases(tmp_path):
    import re as _re
    a = save(tmp_path, raw_hunt())
    assert _re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", a["modified"])
    b = save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], modified=a["modified"], title="b"))
    assert b["modified"] > a["modified"]
    # an existing copy stamped in the future still loses to the new save
    _write_hunts(tmp_path, "T1003", _raw_entry("h2", "T1003", "future", "2099-01-01T00:00:00.000000Z"))
    c = save(tmp_path, _raw_entry("h2", "T1003", "edit", "2099-01-01T00:00:00.000000Z"))
    assert c["modified"] > "2099-01-01T00:00:00.000000Z" and _loaded(tmp_path)[0][1] == "edit"


# ---- author defaults to the Windows user name (final review item 3)

def test_new_hunt_author_defaults_to_user_name(tmp_path, monkeypatch):
    monkeypatch.setenv("USERNAME", "j.analyst")
    saved = save(tmp_path, raw_hunt())
    assert saved["author"] == "j.analyst"
    assert save(tmp_path, raw_hunt(author="Someone Else"))["author"] == "Someone Else"


def test_author_falls_back_to_getpass_or_none(tmp_path, monkeypatch):
    monkeypatch.delenv("USERNAME", raising=False)
    monkeypatch.setattr(myhunts.getpass, "getuser", lambda: "posix-user")
    assert save(tmp_path, raw_hunt())["author"] == "posix-user"

    def boom():
        raise OSError("no user")
    monkeypatch.setattr(myhunts.getpass, "getuser", boom)
    assert save(tmp_path, raw_hunt())["author"] is None


def test_update_without_author_keeps_stored_author(tmp_path, monkeypatch):
    monkeypatch.setenv("USERNAME", "first")
    a = save(tmp_path, raw_hunt())
    monkeypatch.setenv("USERNAME", "second")
    b = save(tmp_path, raw_hunt(hunt_id=a["hunt_id"], title="Edited"))
    assert b["author"] == "first"
    assert load(tmp_path)[0][0].detections[0].author == "first"


def test_duplicate_without_author_gets_current_user(tmp_path, monkeypatch):
    monkeypatch.setenv("USERNAME", "first")
    a = save(tmp_path, raw_hunt())
    monkeypatch.setenv("USERNAME", "second")
    dup = {k: v for k, v in a.items() if k not in ("hunt_id", "created", "modified")}
    dup["author"] = None   # the editor's Duplicate clears author
    assert save(tmp_path, dup)["author"] == "second"


def test_mine_card_carries_author_and_dates(tmp_path, monkeypatch):
    monkeypatch.setenv("USERNAME", "j.analyst")
    saved = save(tmp_path, raw_hunt())
    det = load(tmp_path)[0][0].detections[0]
    card = compile_card(det, "T1059.001", VERSIONS["kata_7_1"]).to_dict()
    assert card["author"] == "j.analyst"
    assert card["created"] == saved["created"] and card["modified"] == saved["modified"]


# ---------------------------------------------------------------- fix round 1 (bulk import)

def test_new_hunt_reads_only_its_own_technique_file(tmp_path, monkeypatch):
    save(tmp_path, raw_hunt(technique_id="T1003", title="Other"))
    (tmp_path / "T1105.yaml").write_text("this: [is not valid", encoding="utf-8")  # corrupt, unrelated technique
    monkeypatch.setattr(myhunts, "_scan", lambda *a, **k: (_ for _ in ()).throw(AssertionError("scanned")))
    first = save(tmp_path, raw_hunt(title="One"))
    second = save(tmp_path, raw_hunt(title="Two"))
    assert first["hunt_id"] != second["hunt_id"]
    monkeypatch.undo()
    techs, errors = load(tmp_path)
    assert sorted(d.title for t in techs for d in t.detections) == ["One", "Other", "Two"]
    assert len(errors) == 1 and "T1105.yaml" in errors[0]


def test_new_hunt_into_corrupt_own_file_still_refused(tmp_path):
    (tmp_path / "T1059.001.yaml").write_text("hunts: [broken", encoding="utf-8")
    with pytest.raises(ValueError):
        save(tmp_path, raw_hunt())


def test_hand_edited_hunt_file_libyaml_would_accept_is_still_reported(tmp_path):
    text = "technique_id: T1059.001\nhunts:\n- hunt_id: x1\n  title:\tTabbed\n"
    try:
        yaml.safe_load(text)
        pytest.skip("this PyYAML accepts the text")
    except yaml.YAMLError:
        pass
    (tmp_path / "T1059.001.yaml").write_text(text, encoding="utf-8")
    techs, errors = load(tmp_path)
    assert techs == [] and len(errors) == 1 and "T1059.001.yaml" in errors[0]
