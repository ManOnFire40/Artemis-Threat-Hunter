"""Bulk import engine: parse (never writes, never raises) and apply (writes only through the save functions)."""
import csv
import io
import re
import shutil
import zipfile
from pathlib import Path

import pytest
import yaml

from artemis import bulk, myhunts
from artemis.bundle import resource_path
from artemis.mysigma import load_my_sigma
from artemis.myhunts import load_my_hunts, load_my_yara

CATALOG = {"T1059", "T1059.001", "T1003", "T1003.001", "T1055", "T1547.001", "T1105"}
HEADER = ["technique_id", "platform", "title", "query"]
SIGMA = """title: Whoami run
id: 11111111-2222-3333-4444-555555555555
status: test
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    Image|endswith: \\whoami.exe
  condition: sel
tags:
  - attack.t1059.001
"""
SIGMA_NOTAG = SIGMA.replace("11111111-2222-3333-4444-555555555555", "99999999-2222-3333-4444-555555555555") \
    .replace("tags:\n  - attack.t1059.001\n", "")
YARA = """rule Evil_Thing {
  meta:
    mitre_attack = "T1055"
  strings:
    $a = "evil"
  condition:
    $a
}
"""
YARA_NOTECH = YARA.replace('    mitre_attack = "T1055"\n', '    description = "plain"\n').replace("Evil_Thing", "Plain_Thing")


@pytest.fixture
def ctx(tmp_path):
    return bulk.Context.load(resource_path("content"), data_dir=tmp_path / "data", catalog_ids=set(CATALOG))


def write_csv(path, rows, delimiter=",", bom=False, newline="\r\n"):
    buf = io.StringIO()
    csv.writer(buf, delimiter=delimiter, lineterminator=newline).writerows(rows)
    path.write_bytes((b"\xef\xbb\xbf" if bom else b"") + buf.getvalue().encode("utf-8"))
    return path


def tree(p: Path):
    return sorted((str(f.relative_to(p)), f.read_bytes()) for f in p.rglob("*") if f.is_file()) if p.exists() else []


def by_status(res, status):
    return [i for i in res["items"] if i["status"] == status]


def hunts_of(ctx):
    techs, errs = load_my_hunts(ctx.dirs["hunts"], ctx.vocabulary, ctx.event_kinds)
    assert errs == []
    return {(t.id, d.title): d for t in techs for d in t.detections if d.hunt_id}


# ------------------------------------------------------------------ CSV

def test_csv_bom_merge_label_and_case(tmp_path, ctx):
    p = write_csv(tmp_path / "h.csv", [
        ["Technique_ID", "PLATFORM", "Title", "Query", "Author", "Extra"],
        ["T1059.001", "kata_7_1", "Encoded PowerShell", "EventType == 'x'", "me", "zz"],
        ["t1059.001", "splunk sime (spl)".replace("sime", "siem"), " encoded powershell ", "index=x", "", "zz"],
    ], bom=True)
    res = bulk.parse_csv(p, ctx=ctx)
    assert res["error"] is None and res["ignored"] == {"columns": ["Extra"], "files": 0}
    assert len(res["items"]) == 1
    it = res["items"][0]
    assert it["kind"] == "hunt" and it["status"] == "ready" and it["reason"] is None
    assert it["techniques"] == ["T1059.001"] and it["title"] == "Encoded PowerShell"
    assert it["payload"]["mode"] == "raw" and it["payload"]["author"] == "me"
    assert it["payload"]["raw_queries"] == {"kata_7_1": "EventType == 'x'", "splunk_spl": "index=x"}
    assert it["platform"] is None and it["platforms"] == ["kata_7_1", "splunk_spl"]


@pytest.mark.parametrize("delim", [";", "\t", ","])
def test_csv_delimiters(tmp_path, ctx, delim):
    p = write_csv(tmp_path / "h.csv", [HEADER, ["T1059", "splunk_spl", "A", "x=1,2;3"]], delimiter=delim)
    res = bulk.parse_csv(p, ctx=ctx)
    assert res["error"] is None
    assert res["items"][0]["payload"]["raw_queries"] == {"splunk_spl": "x=1,2;3"}


def test_csv_cells_byte_exact(tmp_path, ctx):
    q1 = '=cmd|"/c calc"!A0\r\n  second "quoted" line\n+tail  \n'
    q2 = "  @lead and trail  "
    p = write_csv(tmp_path / "h.csv", [HEADER, ["T1059", "splunk_spl", "One", q1], ["T1003", "kata_7_1", "Two", q2]])
    res = bulk.parse_csv(p, ctx=ctx)
    qs = {i["title"]: i["payload"]["raw_queries"] for i in res["items"]}
    assert qs["One"] == {"splunk_spl": q1} and qs["Two"] == {"kata_7_1": q2}


def test_csv_blank_rows_and_missing_column(tmp_path, ctx):
    p = tmp_path / "h.csv"
    p.write_bytes(b"technique_id,platform,title,query\r\nT1059,splunk_spl,A,q\r\n,,,\r\n\r\n  , ,,\r\n")
    res = bulk.parse_csv(p, ctx=ctx)
    assert len(res["items"]) == 1
    p.write_bytes(b"technique_id,title,query\r\nT1059,A,q\r\n")
    res = bulk.parse_csv(p, ctx=ctx)
    assert res["items"] == [] and "platform" in res["error"]


def test_csv_rejected_rows_say_why(tmp_path, ctx):
    p = write_csv(tmp_path / "h.csv", [
        HEADER,
        ["T9999", "splunk_spl", "A", "q"],
        ["T1059", "nonesuch", "B", "q"],
        ["T1059", "all", "C", "q"],
        ["T1059", "splunk_spl", "D", "  \n "],
        ["T1059", "splunk_spl", "", "q"],
        ["", "splunk_spl", "E", "q"],
        ["T1059", "splunk_spl", "Fine", "q"],
    ])
    res = bulk.parse_csv(p, ctx=ctx)
    reasons = {i["title"]: (i["status"], i["reason"], i["origin"]) for i in res["items"]}
    assert reasons["A"][:2] == ("rejected", "unknown technique id 'T9999'")
    assert reasons["B"][:2] == ("rejected", "unknown platform 'nonesuch'")
    assert reasons["C"][:2] == ("rejected", "unknown platform 'all'")
    assert reasons["D"][:2] == ("rejected", "empty query")
    assert reasons[""][:2] == ("rejected", "title is empty")
    assert reasons["E"][:2] == ("rejected", "technique_id is empty")
    assert reasons["Fine"][0] == "ready"
    assert reasons["A"][2].endswith("row 2")


def test_csv_not_utf8_and_missing_file_never_raise(tmp_path, ctx):
    p = tmp_path / "h.csv"
    p.write_bytes(b"technique_id,platform,title,query\nT1059,splunk_spl,A,\x81\x8d\n")  # undefined in cp1252 too
    assert "UTF-8" in bulk.parse_csv(p, ctx=ctx)["error"]
    res = bulk.parse_csv(tmp_path / "missing.csv", ctx=ctx)
    assert res["items"] == [] and res["error"]
    p.write_bytes(b"")
    assert bulk.parse_csv(p, ctx=ctx)["error"]


def test_csv_too_many_rows(tmp_path, ctx):
    rows = [HEADER] + [["T1059", "splunk_spl", f"t{i}", "q"] for i in range(5001)]
    res = bulk.parse_csv(write_csv(tmp_path / "h.csv", rows), ctx=ctx)
    assert res["items"] == []
    assert "5001" in res["error"] and "import at most 5,000 at a time" in res["error"]


def test_parse_writes_nothing(tmp_path, ctx):
    (tmp_path / "in").mkdir()
    p = write_csv(tmp_path / "in" / "h.csv", [HEADER, ["T1059", "splunk_spl", "A", "q"]])
    (tmp_path / "in" / "r.yml").write_text(SIGMA)
    before = tree(tmp_path)
    bulk.parse_csv(p, ctx=ctx)
    bulk.parse_folder(tmp_path / "in", ctx=ctx)
    bulk.parse_paste("### T1059 | sigma\n" + SIGMA, ctx=ctx)
    assert tree(tmp_path) == before and not ctx.dirs["hunts"].exists()


# ------------------------------------------------------------------ XLSX

def make_xlsx(path, rows, sheet="Sheet1", extra_sheet_first=None):
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws.title = extra_sheet_first or sheet
    if extra_sheet_first:
        ws["A1"] = "unrelated"
        ws = wb.create_sheet(sheet)
    for r in rows:
        ws.append(r)
    wb.save(path)
    return path


def test_xlsx_basic_merge_empty_rows_and_hunts_sheet(tmp_path, ctx):
    rows = [HEADER + ["description", "junk"],
            ["T1059", "kata_7_1", "A", "q1", "d", "j"],
            ["T1059", "Splunk SIEM (SPL)", "A", "q2", None, None],
            [None, None, None, None], [None, "  "]]
    p = make_xlsx(tmp_path / "h.xlsx", rows, sheet="hunts", extra_sheet_first="Notes")
    res = bulk.parse_xlsx(p, ctx=ctx)
    assert res["error"] is None and res["ignored"]["columns"] == ["junk"]
    assert len(res["items"]) == 1
    assert res["items"][0]["payload"]["raw_queries"] == {"kata_7_1": "q1", "splunk_spl": "q2"}
    assert res["items"][0]["payload"]["description"] == "d"


def test_xlsx_formula_cell_read_as_cached_value(tmp_path, ctx):
    p = make_xlsx(tmp_path / "h.xlsx", [HEADER, ["T1059", "splunk_spl", "A", '="ab"&"c"']])
    tmp = tmp_path / "patched.xlsx"
    with zipfile.ZipFile(p) as zi, zipfile.ZipFile(tmp, "w") as zo:
        for n in zi.namelist():
            data = zi.read(n)
            if n == "xl/worksheets/sheet1.xml":
                s = data.decode()
                s2 = s.replace('<c r="D2"><f>', '<c r="D2" t="str"><f>').replace("<v></v>", "<v>cached value</v>")
                assert s2 != s
                data = s2.encode()
            zo.writestr(n, data)
    res = bulk.parse_xlsx(tmp, ctx=ctx)
    assert res["items"][0]["payload"]["raw_queries"] == {"splunk_spl": "cached value"}


def test_xlsx_formula_without_cache_is_empty_query_and_bad_file_never_raises(tmp_path, ctx):
    p = make_xlsx(tmp_path / "h.xlsx", [HEADER, ["T1059", "splunk_spl", "A", "=1+1"]])
    res = bulk.parse_xlsx(p, ctx=ctx)
    assert res["items"][0]["status"] == "rejected" and res["items"][0]["reason"] == "empty query"
    bad = tmp_path / "bad.xlsx"
    bad.write_bytes(b"not a zip")
    assert bulk.parse_xlsx(bad, ctx=ctx)["error"]


def test_xlsx_text_cell_starting_with_equals_kept(tmp_path, ctx):
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws.append(HEADER)
    ws.append(["T1059", "splunk_spl", "A", None])
    c = ws["D2"]
    c.value, c.data_type = "=literal text", "s"
    wb.save(tmp_path / "h.xlsx")
    res = bulk.parse_xlsx(tmp_path / "h.xlsx", ctx=ctx)
    assert res["items"][0]["payload"]["raw_queries"] == {"splunk_spl": "=literal text"}


# ------------------------------------------------------------------ folder

def test_folder_mixed_files(tmp_path, ctx):
    d = tmp_path / "rules"
    (d / "sub").mkdir(parents=True)
    (d / ".git").mkdir()
    (d / ".git" / "x.yml").write_text("title: hidden\ndetection:\n  condition: a\nlogsource: {}\n")
    (d / "a.yml").write_text(SIGMA, encoding="utf-8")
    (d / "sub" / "b.yaml").write_text(SIGMA_NOTAG)
    (d / "sub" / "bad.yml").write_text("title: x\ndetection:\n  sel: [unclosed\n  condition: sel\nlogsource: {}\n")
    (d / "config.yml").write_text("name: ci\non: push\n")
    (d / "broken_config.yml").write_text("a: [unclosed\n")
    (d / "notes.md").write_text("hi")
    (d / "blob.bin").write_bytes(b"\x00\xff\x00")
    (d / "e.yar").write_text(YARA)
    (d / "sub" / "f.yara").write_text(YARA_NOTECH)
    (d / "sub" / "g.yar").write_text("rule broken { condition: ")
    res = bulk.parse_folder(d, ctx=ctx)
    assert res["error"] is None
    got = {i["origin"]: i for i in res["items"]}
    assert got["a.yml"]["kind"] == "sigma" and got["a.yml"]["status"] == "ready"
    assert got["a.yml"]["techniques"] == ["T1059.001"] and got["a.yml"]["title"] == "Whoami run"
    assert got["a.yml"]["payload"]["text"] == SIGMA
    nt = got["sub/b.yaml"]
    assert nt["status"] == "rejected" and nt["reason"].startswith("no technique") and nt["needs_technique"]
    assert got["sub/bad.yml"]["status"] == "rejected" and "line" in got["sub/bad.yml"]["reason"]
    assert got["e.yar"]["kind"] == "yara" and got["e.yar"]["techniques"] == ["T1055"]
    assert got["e.yar"]["title"] == "Evil_Thing"
    assert got["sub/f.yara"]["status"] == "rejected" and got["sub/f.yara"]["needs_technique"]
    assert got["sub/g.yar"]["status"] == "rejected"
    assert "config.yml" not in got and "broken_config.yml" not in got and ".git/x.yml" not in got
    assert res["ignored"]["files"] == 4  # config.yml, broken_config.yml, notes.md, blob.bin
    assert len(res["items"]) == 6


def test_folder_unknown_tag_and_resolution(tmp_path, ctx):
    d = tmp_path / "r"
    d.mkdir()
    (d / "u.yml").write_text(SIGMA.replace("t1059.001", "t9999").replace("1111", "2222"))
    sub = SIGMA.replace("t1059.001", "t1003.002").replace("1111", "3333")  # sub-technique missing -> parent
    (d / "s.yml").write_text(sub)
    res = {i["origin"]: i for i in bulk.parse_folder(d, ctx=ctx)["items"]}
    assert res["u.yml"]["status"] == "rejected" and res["u.yml"]["reason"] == "unknown technique id 'T9999'"
    assert not res["u.yml"].get("needs_technique")
    assert res["s.yml"]["status"] == "ready" and res["s.yml"]["techniques"] == ["T1003"]


def test_folder_cap_message(tmp_path, ctx):
    d = tmp_path / "big"
    d.mkdir()
    for i in range(5001):
        (d / f"{i}.yml").write_text("a: 1")
    res = bulk.parse_folder(d, ctx=ctx)
    assert res["items"] == []
    assert res["error"] == "Folder has 5001 rule files; import at most 5,000 at a time (pick a sub-folder)"


def test_folder_thousand_rules_and_non_folder(tmp_path, ctx):
    d = tmp_path / "many"
    d.mkdir()
    for i in range(300):
        (d / f"{i}.yml").write_text(SIGMA.replace("11111111", f"{i:08d}"))
    res = bulk.parse_folder(d, ctx=ctx)
    assert len(res["items"]) == 300 and all(i["status"] == "ready" for i in res["items"])
    assert bulk.parse_folder(tmp_path / "nope", ctx=ctx)["error"]
    assert bulk.parse_folder(d / "0.yml", ctx=ctx)["error"]


def test_folder_non_utf8_rule_file_is_rejected_not_raised(tmp_path, ctx):
    d = tmp_path / "r"
    d.mkdir()
    (d / "x.yar").write_bytes(b"rule x { \xff }")
    res = bulk.parse_folder(d, ctx=ctx)
    assert res["items"][0]["status"] == "rejected" and "UTF-8" in res["items"][0]["reason"]


def test_sigma_text_with_crlf_and_bom_kept_exact(tmp_path, ctx):
    d = tmp_path / "r"
    d.mkdir()
    crlf = SIGMA.replace("\n", "\r\n")
    (d / "a.yml").write_bytes(crlf.encode())
    res = bulk.parse_folder(d, ctx=ctx)
    assert res["items"][0]["payload"]["text"] == crlf


# ------------------------------------------------------------------ paste

def test_paste_markers(ctx):
    text = ("### T1059.001 | splunk_spl | Encoded | PowerShell\n"
            "index=a\n  | search b  \n\n"
            "### T1059.001 | kata_7_1 | encoded | powershell\n"
            "EventType == 'x'\n\n\n"
            "### T1059 | sigma\n" + SIGMA_NOTAG + "\n"
            "### T1055 | yara\n" + YARA_NOTECH + "\n")
    res = bulk.parse_paste(text, ctx=ctx)
    assert res["error"] is None and len(res["items"]) == 3
    h, s, y = res["items"]
    assert h["kind"] == "hunt" and h["title"] == "Encoded | PowerShell"
    assert h["payload"]["raw_queries"] == {"splunk_spl": "index=a\n  | search b  ", "kata_7_1": "EventType == 'x'"}
    assert s["kind"] == "sigma" and s["techniques"] == ["T1059"] and s["status"] == "ready"
    assert s["payload"]["text"] == SIGMA_NOTAG
    assert y["kind"] == "yara" and y["techniques"] == ["T1055"] and y["status"] == "ready"


def test_paste_sigma_marker_plus_tags(ctx):
    res = bulk.parse_paste("### T1003 | sigma\n" + SIGMA, ctx=ctx)
    assert res["items"][0]["techniques"] == ["T1003", "T1059.001"]


def test_paste_errors(ctx):
    res = bulk.parse_paste("stray text\n### T1059 | splunk_spl | A\nq\n### T9999 | splunk_spl | B\nq\n"
                           "### T1059 | splunk_spl | C\n\n### T1059 | wat\nx\n### T1059 | sigma\nnot: [valid\n", ctx=ctx)
    reasons = [(i["title"], i["reason"]) for i in res["items"]]
    assert reasons[0][1] == "text before the first ### marker"
    assert reasons[1][1] is None
    assert reasons[2][1] == "unknown technique id 'T9999'"
    assert reasons[3][1] == "empty query"
    assert reasons[4][1].startswith("bad marker")
    assert reasons[5][1].startswith("invalid Sigma rule") and "line" in reasons[5][1]
    assert bulk.parse_paste("", ctx=ctx)["items"] == [] and bulk.parse_paste(None, ctx=ctx)["error"]


def test_paste_cap(ctx):
    text = "".join(f"### T1059 | splunk_spl | t{i}\nq\n" for i in range(5001))
    res = bulk.parse_paste(text, ctx=ctx)
    assert res["items"] == [] and "5001" in res["error"] and "import at most 5,000 at a time" in res["error"]


def test_paste_same_platform_twice_becomes_duplicate_hunt(ctx):
    res = bulk.parse_paste("### T1059 | splunk_spl | A\nq1\n### T1059 | splunk_spl | A\nq2\n", ctx=ctx)
    a, b = res["items"]
    assert a["status"] == "ready" and b["status"] == "duplicate" and b["duplicate_of"] == a["key"]
    assert b["choices"] == ["skip", "replace", "keep_both"]


# ------------------------------------------------------------------ duplicates (preview)

def save_hunt(ctx, tid, title, q="old"):
    ctx.dirs["hunts"].mkdir(parents=True, exist_ok=True)
    return myhunts.save_hunt(ctx.dirs["hunts"], {"mode": "raw", "technique_id": tid, "title": title,
                                                  "raw_queries": {"splunk_spl": q}},
                             vocabulary=ctx.vocabulary, event_kinds=ctx.event_kinds,
                             known_targets=set(ctx.targets))


def test_hunt_duplicate_of_stored_trimmed_case_insensitive(ctx):
    saved = save_hunt(ctx, "T1059", "Encoded PowerShell")
    res = bulk.parse_paste("### T1059 | kata_7_1 |  encoded powershell \nq\n### T1003 | kata_7_1 | encoded powershell\nq\n",
                           ctx=ctx)
    a, b = res["items"]
    assert a["status"] == "duplicate" and a["duplicate_of"] == f"stored:{saved['hunt_id']}"
    assert a["choices"] == ["skip", "replace", "keep_both"] and a["default_choice"] == "skip"
    assert b["status"] == "ready" and b["choices"] == [] and b["default_choice"] is None


def test_sigma_duplicates_stored_earlier_and_bundled(ctx):
    from artemis.mysigma import save_sigma
    ctx.dirs["sigma"].mkdir(parents=True)
    save_sigma(ctx.dirs["sigma"], SIGMA, None)
    ctx.bundled_sigma = {"aaaaaaaa-0000-0000-0000-000000000000"}
    hq = SIGMA.replace("11111111-2222-3333-4444-555555555555", "aaaaaaaa-0000-0000-0000-000000000000")
    res = bulk.parse_paste(f"### T1059 | sigma\n{SIGMA}\n### T1059 | sigma\n{hq}\n### T1059 | sigma\n{hq}\n"
                           f"### T1003 | sigma\n{SIGMA_NOTAG}\n### T1003 | sigma\n{SIGMA_NOTAG}", ctx=ctx)
    stored, bundled, again, a, b = res["items"]
    assert stored["status"] == "duplicate" and stored["duplicate_of"] == "stored:11111111-2222-3333-4444-555555555555"
    assert bundled["status"] == "duplicate" and bundled["reason"] == "already bundled from SigmaHQ"
    assert bundled["default_choice"] == "skip" and bundled["choices"] == ["skip", "keep_both"]
    assert bundled["duplicate_of"] == "sigmahq:aaaaaaaa-0000-0000-0000-000000000000"
    assert again["status"] == "duplicate" and again["duplicate_of"] == bundled["key"]
    assert a["status"] == "ready" and b["status"] == "duplicate" and b["duplicate_of"] == a["key"]
    assert b["choices"] == ["skip", "replace", "keep_both"]


def test_sigma_without_id_keyed_by_normalised_text(ctx):
    noid = re.sub(r"id: .*\n", "", SIGMA)
    res = bulk.parse_paste(f"### T1003 | sigma\n{noid}\n### T1003 | sigma\n{noid.replace(chr(10), chr(13) + chr(10))}",
                           ctx=ctx)
    assert [i["status"] for i in res["items"]] == ["ready", "duplicate"]


def test_yara_duplicates_and_same_text_merge(ctx):
    from artemis.myhunts import save_yara
    ctx.dirs["yara"].mkdir(parents=True)
    save_yara(ctx.dirs["yara"], "T1003", YARA)
    save_yara(ctx.dirs["yara"], "T1003", YARA_NOTECH)
    other = YARA.replace('"evil"', '"other"')
    res = bulk.parse_paste(f"### T1055 | yara\n{YARA}\n### T1105 | yara\n{YARA}\n", ctx=ctx)
    assert len(res["items"]) == 1  # same text under two techniques is one rule
    it = res["items"][0]
    assert it["techniques"] == ["T1055", "T1105"] and it["status"] == "ready"  # stored under T1003 only
    # different text, same name, stored
    res = bulk.parse_paste(f"### T1055 | yara\n{other}\n", ctx=ctx)
    d = res["items"][0]
    assert d["status"] == "duplicate" and d["choices"] == ["skip", "replace"] and "different text" in d["reason"]
    # same name twice in one paste with different text
    res = bulk.parse_paste(f"### T1055 | yara\n{YARA_NOTECH}\n### T1055 | yara\n{YARA_NOTECH.replace('evil', 'x')}", ctx=ctx)
    assert [i["status"] for i in res["items"]] == ["ready", "duplicate"]
    assert res["items"][1]["duplicate_of"] == res["items"][0]["key"]
    # identical text, already stored under every incoming technique
    res = bulk.parse_paste(f"### T1003 | yara\n{YARA_NOTECH}\n", ctx=ctx)
    assert res["items"][0]["status"] == "duplicate" and res["items"][0]["choices"] == ["skip", "replace"]


# ------------------------------------------------------------------ Artemis files

def test_artemis_files_merge_and_cross_file_duplicates(tmp_path, ctx):
    src = bulk.Context.load(resource_path("content"), data_dir=tmp_path / "src", catalog_ids=set(CATALOG))
    from artemis.mysigma import save_sigma
    from artemis.myhunts import save_yara, export_hunts
    for d in src.dirs.values():
        d.mkdir(parents=True)
    save_hunt(src, "T1059", "Raw one")
    save_sigma(src.dirs["sigma"], SIGMA, None)
    save_yara(src.dirs["yara"], "T1055", YARA)
    f1, f2 = tmp_path / "a.artemis-hunts.yaml", tmp_path / "b.artemis-hunts.yaml"
    export_hunts(src.dirs["hunts"], f1, vocabulary=src.vocabulary, event_kinds=src.event_kinds,
                 yara_dir=src.dirs["yara"], sigma_dir=src.dirs["sigma"])
    shutil.copy(f1, f2)
    junk = tmp_path / "c.yaml"
    junk.write_text("format: other/1\n")
    res = bulk.parse_artemis_files([f1, f2, junk, tmp_path / "missing.yaml"], ctx=ctx)
    assert res["error"] is None
    kinds = [(i["kind"], i["status"]) for i in res["items"]]
    assert kinds.count(("hunt", "ready")) == 1 and kinds.count(("hunt", "duplicate")) == 1
    assert kinds.count(("sigma", "ready")) == 1 and kinds.count(("sigma", "duplicate")) == 1
    assert [i["kind"] for i in res["items"]].count("yara") == 1  # identical text across files = one rule
    rej = by_status(res, "rejected")
    assert len(rej) == 2 and all("artemis-hunts/1" in i["reason"] or i["reason"] for i in rej)
    hunt = next(i for i in res["items"] if i["kind"] == "hunt" and i["status"] == "ready")
    assert "hunt_id" not in hunt["payload"] or hunt["payload"]["hunt_id"] is None
    assert hunt["payload"]["raw_queries"] == {"splunk_spl": "old"}
    sig = next(i for i in res["items"] if i["kind"] == "sigma" and i["status"] == "ready")
    assert sig["techniques"] == ["T1059.001"] and sig["payload"]["text"] == SIGMA
    assert bulk.parse_artemis_files([], ctx=ctx)["error"]


def test_artemis_file_unknown_technique_rejected(tmp_path, ctx):
    f = tmp_path / "x.yaml"
    f.write_text(yaml.safe_dump({"format": "artemis-hunts/1", "hunts": [
        {"hunt_id": "h1", "technique_id": "T9999", "title": "T", "mode": "raw", "raw_queries": {"splunk_spl": "q"}},
        {"hunt_id": "h2", "technique_id": "T1059", "title": "U", "mode": "raw", "raw_queries": {"nope": "q"}}],
        "yara": [{"technique_id": "T9999", "text": YARA}]}))
    res = bulk.parse_artemis_files([f], ctx=ctx)
    assert [i["status"] for i in res["items"]] == ["rejected"] * 3
    assert res["items"][0]["reason"] == "unknown technique id 'T9999'"
    assert "unknown target" in res["items"][1]["reason"]
    assert res["items"][2]["reason"] == "unknown technique id 'T9999'"


# ------------------------------------------------------------------ apply

def parse_ok(text, ctx):
    return bulk.parse_paste(text, ctx=ctx)["items"]


def test_apply_imports_all_kinds_and_report(ctx):
    items = parse_ok("### T1059 | splunk_spl | Alpha\nq-alpha\n### T1059 | sigma\n" + SIGMA +
                     "\n### T1055 | yara\n" + YARA + "\n### T9999 | splunk_spl | Bad\nq\n", ctx)
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["imported"] == {"hunt": 1, "sigma": 1, "yara": 1}
    assert res["skipped"] == 0 and res["rejected"] == 1 and res["errors"] == []
    h = hunts_of(ctx)[("T1059", "Alpha")]
    assert h.raw_queries == {"splunk_spl": "q-alpha"}
    rules, _ = load_my_sigma(ctx.dirs["sigma"])
    assert [r.title for r in rules] == ["Whoami run"]
    assert [r.name for r in load_my_yara(ctx.dirs["yara"])[0]] == ["Evil_Thing"]
    rep = res["report"]
    assert "Imported" in rep and "Alpha" in rep and "Whoami run" in rep and "Evil_Thing" in rep
    assert "Rejected" in rep and "unknown technique id 'T9999'" in rep and "Skipped" in rep


def test_apply_hunt_skip_replace_keep_both(ctx):
    old = save_hunt(ctx, "T1059", "Dup")
    save_hunt(ctx, "T1003", "Dup2")
    items = parse_ok("### T1059 | kata_7_1 | Dup\nnew\n### T1003 | kata_7_1 | Dup2\nnew2\n", ctx)
    a, b = items
    res = bulk.apply(items, {a["key"]: "skip", b["key"]: "keep_both"}, ctx.dirs, ctx=ctx)
    assert res["imported"]["hunt"] == 1 and res["skipped"] == 1
    got = hunts_of(ctx)
    assert got[("T1059", "Dup")].raw_queries == {"splunk_spl": "old"}
    assert got[("T1003", "Dup2")].raw_queries == {"splunk_spl": "old"}
    assert got[("T1003", "Dup2 (2)")].raw_queries == {"kata_7_1": "new2"}
    res = bulk.apply(items, {a["key"]: "replace", b["key"]: "keep_both"}, ctx.dirs, ctx=ctx)
    got = hunts_of(ctx)
    assert got[("T1059", "Dup")].raw_queries == {"kata_7_1": "new"}  # whole hunt replaced
    assert got[("T1059", "Dup")].hunt_id == old["hunt_id"]
    assert ("T1003", "Dup2 (3)") in got


def test_apply_default_for_duplicate_is_skip(ctx):
    save_hunt(ctx, "T1059", "Dup")
    items = parse_ok("### T1059 | kata_7_1 | Dup\nnew\n", ctx)
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["imported"]["hunt"] == 0 and res["skipped"] == 1
    assert "already" in res["report"] or "duplicate" in res["report"]


def test_apply_within_import_duplicate_replace_and_keep_both(ctx):
    items = parse_ok("### T1059 | splunk_spl | Same\nfirst\n### T1059 | splunk_spl | Same\nsecond\n"
                     "### T1059 | splunk_spl | Same\nthird\n", ctx)
    res = bulk.apply(items, {items[1]["key"]: "keep_both", items[2]["key"]: "replace"}, ctx.dirs, ctx=ctx)
    got = hunts_of(ctx)
    assert res["imported"]["hunt"] == 3
    assert got[("T1059", "Same")].raw_queries == {"splunk_spl": "third"}
    assert got[("T1059", "Same (2)")].raw_queries == {"splunk_spl": "second"}


def test_apply_sigma_replace_keep_both_bundled(ctx):
    from artemis.mysigma import save_sigma
    ctx.dirs["sigma"].mkdir(parents=True)
    save_sigma(ctx.dirs["sigma"], SIGMA, ["T1003"])
    ctx.bundled_sigma = {"aaaaaaaa-0000-0000-0000-000000000000"}
    hq = SIGMA.replace("11111111-2222-3333-4444-555555555555", "aaaaaaaa-0000-0000-0000-000000000000")
    items = parse_ok(f"### T1059 | sigma\n{SIGMA}\n### T1059 | sigma\n{hq}\n", ctx)
    dup, bun = items
    bulk.apply(items, {}, ctx.dirs, ctx=ctx)  # defaults: both skipped
    assert [r.rule_id for r in load_my_sigma(ctx.dirs["sigma"])[0]] == ["11111111-2222-3333-4444-555555555555"]
    res = bulk.apply(items, {dup["key"]: "keep_both", bun["key"]: "keep_both"}, ctx.dirs, ctx=ctx)
    ids = sorted(r.rule_id for r in load_my_sigma(ctx.dirs["sigma"])[0])
    assert ids == ["11111111-2222-3333-4444-555555555555", "11111111-2222-3333-4444-555555555555-2",
                   "aaaaaaaa-0000-0000-0000-000000000000"]
    assert res["imported"]["sigma"] == 2
    res = bulk.apply(items[:1], {dup["key"]: "replace"}, ctx.dirs, ctx=ctx)
    assert len(load_my_sigma(ctx.dirs["sigma"])[0]) == 3
    rule = next(r for r in load_my_sigma(ctx.dirs["sigma"])[0] if r.rule_id.endswith("5555"))
    assert rule.techniques == ["T1059", "T1059.001"] and rule.text == SIGMA  # techniques now from the incoming item


def test_apply_yara_skip_replace_and_p1(ctx):
    from artemis.myhunts import save_yara
    ctx.dirs["yara"].mkdir(parents=True)
    save_yara(ctx.dirs["yara"], "T1003", YARA)
    new = YARA.replace('"evil"', '"other"')
    items = parse_ok(f"### T1055 | yara\n{new}\n", ctx)
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["skipped"] == 1 and "evil" in (ctx.dirs["yara"] / "T1003.yar").read_text()
    res = bulk.apply(items, {items[0]["key"]: "keep_both"}, ctx.dirs, ctx=ctx)
    assert res["skipped"] == 1 and "evil" in (ctx.dirs["yara"] / "T1003.yar").read_text()
    res = bulk.apply(items, {items[0]["key"]: "replace"}, ctx.dirs, ctx=ctx)
    assert res["imported"]["yara"] == 1
    assert '"other"' in (ctx.dirs["yara"] / "T1003.yar").read_text()
    assert '"other"' in (ctx.dirs["yara"] / "T1055.yar").read_text()
    # same text under several techniques: one rule, written under each
    items = parse_ok(f"### T1105 | yara\n{YARA_NOTECH}\n### T1059 | yara\n{YARA_NOTECH}\n", ctx)
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["imported"]["yara"] == 1
    assert (ctx.dirs["yara"] / "T1105.yar").exists() and (ctx.dirs["yara"] / "T1059.yar").exists()


def test_apply_needs_technique_assigned_and_unassigned(ctx, tmp_path):
    d = tmp_path / "r"
    d.mkdir()
    (d / "a.yml").write_text(SIGMA_NOTAG)
    (d / "b.yar").write_text(YARA_NOTECH)
    items = bulk.parse_folder(d, ctx=ctx)["items"]
    assert all(i["status"] == "rejected" and i["needs_technique"] for i in items)
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["rejected"] == 2 and res["imported"] == {"hunt": 0, "sigma": 0, "yara": 0}
    items[0]["techniques"] = ["T1105"]
    items[1]["techniques"] = ["T9999"]
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["imported"]["sigma"] == 1 and res["rejected"] == 1
    assert "unknown technique id 'T9999'" in res["report"]
    assert load_my_sigma(ctx.dirs["sigma"])[0][0].techniques == ["T1105"]


def test_apply_failure_is_listed_and_rest_continue(ctx, monkeypatch):
    items = parse_ok("### T1059 | splunk_spl | A\nq\n### T1003 | splunk_spl | B\nq\n", ctx)
    real = bulk.save_hunt

    def flaky(dirpath, hunt, **kw):
        if hunt["title"] == "A":
            raise OSError("disk full")
        return real(dirpath, hunt, **kw)
    monkeypatch.setattr(bulk, "save_hunt", flaky)
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["imported"]["hunt"] == 1 and len(res["errors"]) == 1 and "disk full" in res["errors"][0]
    assert "Failed" in res["report"] and "disk full" in res["report"]


def test_apply_never_raises_on_garbage(ctx):
    res = bulk.apply([{"kind": "wat"}, "x", {"kind": "hunt", "status": "ready", "payload": None, "key": "k"}], {},
                     ctx.dirs, ctx=ctx)
    assert res["imported"] == {"hunt": 0, "sigma": 0, "yara": 0} and res["errors"]
    assert isinstance(bulk.apply(None, None, ctx.dirs, ctx=ctx)["report"], str)


def test_apply_roundtrip_from_artemis_files_keeps_text_exact(tmp_path, ctx):
    src = bulk.Context.load(resource_path("content"), data_dir=tmp_path / "src", catalog_ids=set(CATALOG))
    from artemis.mysigma import save_sigma
    from artemis.myhunts import export_hunts
    nasty = 'a "b" \'c\'\n  =x  \r\n  '
    for d in src.dirs.values():
        d.mkdir(parents=True)
    save_hunt(src, "T1059", "Nasty", nasty)
    save_sigma(src.dirs["sigma"], SIGMA.replace("\n", "\r\n"), None)
    f = tmp_path / "e.artemis-hunts.yaml"
    export_hunts(src.dirs["hunts"], f, vocabulary=src.vocabulary, event_kinds=src.event_kinds,
                 sigma_dir=src.dirs["sigma"])
    items = bulk.parse_artemis_files([f], ctx=ctx)["items"]
    bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert hunts_of(ctx)[("T1059", "Nasty")].raw_queries == {"splunk_spl": nasty}
    assert load_my_sigma(ctx.dirs["sigma"])[0][0].text == SIGMA.replace("\n", "\r\n")


def test_data_dir_unchanged_until_apply_and_choices_keys_unique(ctx):
    items = parse_ok("### T1059 | splunk_spl | A\nq\n### T1059 | splunk_spl | A\nq\n", ctx)
    assert len({i["key"] for i in items}) == 2
    assert not ctx.dirs["hunts"].exists()


# ------------------------------------------------------------------ template

@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
def test_template_roundtrip(tmp_path, ctx, fmt):
    p = tmp_path / f"artemis-hunts-template.{fmt}"
    bulk.write_template(p, fmt)
    res = (bulk.parse_csv if fmt == "csv" else bulk.parse_xlsx)(p, ctx=ctx)
    assert res["error"] is None and res["ignored"]["columns"] == []
    assert len(res["items"]) == 1 and res["items"][0]["status"] == "ready"
    assert sorted(res["items"][0]["payload"]["raw_queries"]) == ["kata_7_1", "splunk_spl"]
    if fmt == "csv":
        lines = p.read_bytes().decode("utf-8-sig").splitlines()
        assert lines[0] == "technique_id,platform,title,query,description,false_positives,author"
    with pytest.raises(ValueError):
        bulk.write_template(p, "pdf")


# ------------------------------------------------------------------ fix round 1

def test_csv_cp1252_fallback_warns_and_utf8_stays_exact(tmp_path, ctx):
    p = tmp_path / "h.csv"
    p.write_bytes("technique_id,platform,title,query\r\nT1059,splunk_spl,Caf\xe9,q \x96 x\r\n".encode("latin-1"))
    res = bulk.parse_csv(p, ctx=ctx)
    assert res["error"] is None and res["items"][0]["title"] == "Caf\u00e9"
    assert res["items"][0]["payload"]["raw_queries"] == {"splunk_spl": "q \u2013 x"}
    assert res["warnings"] == ["read as Windows-1252 (not UTF-8) \u2014 check non-English characters"]
    q = write_csv(tmp_path / "u.csv", [HEADER, ["T1059", "splunk_spl", "Caf\u00e9", "q \u2013 x"]])
    ok = bulk.parse_csv(q, ctx=ctx)
    assert ok["warnings"] == [] and ok["items"][0]["payload"]["raw_queries"] == {"splunk_spl": "q \u2013 x"}
    assert bulk.parse_paste("### T1059 | splunk_spl | A\nq\n", ctx=ctx)["warnings"] == []


def test_title_with_newline_rejected(tmp_path, ctx):
    p = write_csv(tmp_path / "h.csv", [HEADER, ["T1059", "splunk_spl", "Line one\nline two", "q"]])
    it = bulk.parse_csv(p, ctx=ctx)["items"][0]
    assert it["status"] == "rejected" and it["reason"] == "title must be a single line"


def many_hunts(ctx, n):
    return bulk.parse_paste("".join(f"### T1059 | splunk_spl | H{i}\nq{i}\n" for i in range(n)), ctx=ctx)["items"]


def test_apply_stops_after_20_consecutive_failures(ctx, monkeypatch):
    items = many_hunts(ctx, 30)
    monkeypatch.setattr(bulk, "save_hunt", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["processed"] == 20 and res["total"] == 30
    assert res["stopped"] == "stopped after 20 of 30: OSError: disk full"
    assert "Processed 20 of 30" in res["report"] and "stopped after 20 of 30" in res["report"].lower()


def test_apply_failures_not_consecutive_do_not_stop(ctx, monkeypatch):
    items = many_hunts(ctx, 60)
    real = bulk.save_hunt
    monkeypatch.setattr(bulk, "save_hunt", lambda d, h, **k: (_ for _ in ()).throw(OSError("x"))
                        if int(h["title"][1:]) % 2 else real(d, h, **k))
    res = bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    assert res["stopped"] is None and res["processed"] == 60 and res["imported"]["hunt"] == 30


def test_apply_interrupt_builds_report_then_reraises(ctx, monkeypatch):
    items = many_hunts(ctx, 5)
    real, seen = bulk.save_hunt, []

    def hunt(d, h, **k):
        if h["title"] == "H2":
            raise KeyboardInterrupt
        return real(d, h, **k)
    monkeypatch.setattr(bulk, "save_hunt", hunt)
    real_report = bulk._report
    monkeypatch.setattr(bulk, "_report", lambda *a: seen.append(a) or real_report(*a))
    with pytest.raises(KeyboardInterrupt):
        bulk.apply(items, {}, ctx.dirs, ctx=ctx)
    imported, outcomes, errors, done, total, stopped = seen[0]
    assert imported["hunt"] == 2 and done == 2 and total == 5 and stopped.startswith("interrupted after 2 of 5")
    assert len(hunts_of(ctx)) == 2


def test_apply_progress_callback(ctx):
    calls = []
    bulk.apply(many_hunts(ctx, 3), {}, ctx.dirs, ctx=ctx, progress=lambda d, t, c: calls.append((d, t, c)))
    assert calls == [(1, 3, "H0"), (2, 3, "H1"), (3, 3, "H2")]


def sigma_items(ctx, n, start=0):
    text = "".join(f"### T1059.001 | sigma\n{SIGMA.replace('11111111', f'{i:08d}')}\n" for i in range(start, start + n))
    return bulk.parse_paste(text, ctx=ctx)["items"]


def test_apply_sigma_uses_batched_index_writes(ctx, monkeypatch):
    from artemis import mysigma
    writes = []
    real = mysigma._write_index
    monkeypatch.setattr(mysigma, "_write_index", lambda *a, **k: writes.append(1) or real(*a, **k))
    res = bulk.apply(sigma_items(ctx, 250), {}, ctx.dirs, ctx=ctx)
    assert res["imported"]["sigma"] == 250 and len(writes) == 3  # 100 + 100 + 50
    assert len(load_my_sigma(ctx.dirs["sigma"])[0]) == 250


def test_apply_sigma_index_failure_marks_pending_failed(ctx, monkeypatch):
    from artemis import mysigma
    monkeypatch.setattr(mysigma, "_write_index", lambda *a, **k: (_ for _ in ()).throw(OSError("no space")))
    res = bulk.apply(sigma_items(ctx, 5), {}, ctx.dirs, ctx=ctx)
    assert res["imported"]["sigma"] == 0 and all(o["outcome"] == "failed" for o in res["outcomes"])
    assert "no space" in res["report"] and not list(ctx.dirs["sigma"].glob("*.yml"))


def test_apply_perf_sigma_batches(ctx):
    import time
    t = time.time()
    res = bulk.apply(sigma_items(ctx, 1500), {}, ctx.dirs, ctx=ctx)
    first = time.time() - t
    assert res["imported"]["sigma"] == 1500 and first < 30, first
    t = time.time()
    res = bulk.apply(sigma_items(ctx, 500, start=1500), {}, ctx.dirs, ctx=ctx)
    assert res["imported"]["sigma"] == 500 and time.time() - t < 30
    ids = sorted(CATALOG)
    text = "".join(f"### {ids[i % len(ids)]} | splunk_spl | H{i}\nq{i}\n" for i in range(210))
    t = time.time()
    hunts = bulk.apply(bulk.parse_paste(text, ctx=ctx)["items"], {}, ctx.dirs, ctx=ctx)
    assert hunts["imported"]["hunt"] == 210 and time.time() - t < 30
