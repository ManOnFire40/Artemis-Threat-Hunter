"""Cases: notes, evidence tags, the timeline and the hunt report (Markdown and PDF)."""
import re
import zlib

import pytest

from artemis import cases
from artemis.app import Api
from artemis.pdfwriter import PdfDoc, wrap, text_width

RUN = {"title": "WMI process call create", "technique_id": "T1047", "technique_name": "Windows Management Instrumentation",
       "target_id": "splunk_spl", "platform_label": "Splunk", "query": 'index=win EventCode=1 "process call create"',
       "window_label": "Last 24 hours", "count": 3,
       "columns": ["_time", "host", "CommandLine"],
       "rows": [["2026-12-10 09:01", "ws-17", "wmic process call create calc"],
                ["2026-12-10 09:05", "srv-02", "wmic /node:x process call create"]]}


def _pdf_text(data: bytes) -> str:
    out = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", data, re.S):
        out.append(zlib.decompress(m.group(1)).decode("latin-1"))
    return "\n".join(out)


def test_case_lifecycle_and_timeline(tmp_path):
    c = cases.save(tmp_path, {"name": "WMI lateral movement", "summary": "Spike of wmic on servers"})
    assert c["status"] == "open" and c["timeline"][0]["kind"] == "opened"
    c = cases.add_hits(tmp_path, c["id"], RUN)
    assert len(c["evidence"]) == 2 and len(c["queries"]) == 1
    assert all(e["tag"] == "unreviewed" for e in c["evidence"])
    c = cases.add_hits(tmp_path, c["id"], {**RUN, "rows": [RUN["rows"][0]]})  # same query again: one entry
    assert len(c["queries"]) == 1 and len(c["evidence"]) == 3
    e1, e2 = c["evidence"][0]["id"], c["evidence"][1]["id"]
    c = cases.tag(tmp_path, c["id"], e1, "true_positive", "ws-17 is a finance workstation")
    c = cases.tag(tmp_path, c["id"], e2, "false_positive", "SCCM")
    c = cases.add_note(tmp_path, c["id"], "Isolated ws-17", "2020-01-01T09:30")
    c = cases.add_evidence(tmp_path, c["id"], "EDR alert 4411 on ws-17", "from CrowdStrike")
    assert cases.counts(c) == {"unreviewed": 2, "true_positive": 1, "false_positive": 1, "evidence": 4,
                               "queries": 1, "notes": 1}
    kinds = [t["kind"] for t in cases.timeline(c)]
    assert kinds.count("tag") == 2 and "note" in kinds and kinds.index("note") < kinds.index("tag")  # by time
    c = cases.save(tmp_path, {"id": c["id"], "status": "closed"})
    assert c["timeline"][-1]["text"] == "Case closed"
    listed, errors = cases.list_all(tmp_path)
    assert errors == [] and listed[0]["counts"]["true_positive"] == 1
    c = cases.remove(tmp_path, c["id"], "evidence", e2)
    assert len(c["evidence"]) == 3


def test_refuses_bad_input(tmp_path):
    c = cases.save(tmp_path, {"name": "x"})
    with pytest.raises(ValueError, match="name"):
        cases.save(tmp_path, {"name": " "})
    with pytest.raises(ValueError, match="no rows"):
        cases.add_hits(tmp_path, c["id"], {**RUN, "rows": []})
    with pytest.raises(ValueError, match="not a date"):
        cases.add_note(tmp_path, c["id"], "n", "yesterday-ish")
    with pytest.raises(ValueError, match="unknown tag"):
        cases.add_evidence(tmp_path, c["id"], "x", tag="maybe")
    with pytest.raises(ValueError, match="unknown case"):
        cases.load(tmp_path, "../../etc/passwd")


def test_report_markdown_and_pdf(tmp_path):
    c = cases.save(tmp_path, {"name": "WMI (lateral) \\ movement", "summary": "Café | spike"})
    c = cases.add_hits(tmp_path, c["id"], RUN)
    c = cases.tag(tmp_path, c["id"], c["evidence"][0]["id"], "true_positive", "confirmed")
    c = cases.tag(tmp_path, c["id"], c["evidence"][1]["id"], "false_positive")
    md = cases.markdown(c)
    assert md.startswith("# Hunt report: WMI (lateral)")
    assert "## Findings" in md and "### E1 · WMI process call create" in md and "confirmed" in md
    assert '```\nindex=win EventCode=1 "process call create"\n```' in md
    assert "| host | ws-17 |" in md and "Café | spike" in md
    assert "srv-02" in md and "srv-02" not in cases.markdown(c, include_false_positives=False)
    data = cases.pdf(c)
    assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
    text = _pdf_text(data)
    assert "WMI \\(lateral\\) \\\\ movement" in text and "HUNT REPORT" in text and "Caf\\351" in text and "Page 1 of" in text
    # The xref offsets point at the objects.
    xref = int(data.rsplit(b"startxref\n", 1)[1].split(b"\n")[0])
    assert data[xref:xref + 4] == b"xref"
    first = int(data[xref:].split(b"\n")[3].split()[0])
    assert data[first:first + 7] == b"1 0 obj"


def test_pdf_wraps_and_paginates():
    lines = wrap("a" * 500, "mono", 8, 200)
    assert all(text_width(l, "mono", 8) <= 200 for l in lines) and "".join(lines) == "a" * 500
    d = PdfDoc("t")
    for i in range(200):
        d.paragraph(f"line {i}")
    d.code("\n".join(f"q{i}" for i in range(200)))
    data = d.build()
    assert len(d.pages) > 3 and data.count(b"/Type /Page ") == len(d.pages)


def test_api_report_and_hits(tmp_path):
    out = tmp_path / "r.pdf"
    api = Api(dialog=lambda kind, name="": str(out), data_dir=tmp_path)
    cid = api.case_save({"name": "Case A"})["case"]["id"]
    res = api.case_add_hits(cid, RUN)
    assert len(res["case"]["evidence"]) == 2 and res["tags"]["true_positive"] == "True positive"
    assert api.case_report(cid, "pdf")["path"] == str(out) and out.read_bytes().startswith(b"%PDF")
    out2 = tmp_path / "r.md"
    api2 = Api(dialog=lambda kind, name="": str(out2), data_dir=tmp_path)
    api2.case_report(cid, "md")
    assert out2.read_text(encoding="utf-8").startswith("# Hunt report: Case A")
    assert "error" in api.case_report(cid, "docx")
    assert api.case_list()["cases"][0]["id"] == cid
    assert api.case_delete(cid) == {"ok": True} and api.case_list()["cases"] == []


def test_analyst_name_on_the_case_and_report(tmp_path):
    c = cases.save(tmp_path, {"name": "First", "analyst": "  Mohamed Ehab "})
    assert c["analyst"] == "Mohamed Ehab"
    c2 = cases.save(tmp_path, {"name": "Second"})  # a new case starts with the last analyst used
    assert c2["analyst"] == "Mohamed Ehab"
    assert "| Analyst | Mohamed Ehab |" in cases.markdown(c2)
    text = _pdf_text(cases.pdf(c2))
    assert "Mohamed Ehab" in text and "Prepared by Mohamed Ehab" in text
    c2 = cases.save(tmp_path, {"id": c2["id"], "analyst": ""})
    assert "Analyst" not in cases.markdown(c2).split("## Summary")[0]
    with pytest.raises(ValueError, match="analyst"):
        cases.save(tmp_path, {"id": c2["id"], "analyst": "x" * 121})


def test_report_uses_the_app_dark_theme(tmp_path):
    c = cases.save(tmp_path, {"name": "Dark"})
    page = _pdf_text(cases.pdf(c)).split("\n")
    # The first thing drawn on every page is a full-page rectangle in the app background colour (#0a0f1c).
    assert re.search(r"0\.039 0\.059 0\.110 rg 0\.00 0\.00 595\.28 841\.89 re f", "\n".join(page[:3]))


def test_designed_report_handles_empty_and_large_cases(tmp_path):
    empty = cases.save(tmp_path, {"name": "Nothing found yet"})
    text = _pdf_text(cases.pdf(empty))
    assert "No evidence is marked as a true positive." in text and "END OF REPORT" in text
    assert "Page 1 of" in text and "Case opened: Nothing found yet" in text
    big = cases.save(tmp_path, {"name": "A very long case name " * 5, "summary": "word " * 900, "campaign": "Q4 sweep"})
    rows = [[f"2026-12-10 09:{i % 60:02d}", f"host-{i}", "x" * 300] for i in range(60)]
    big = cases.add_hits(tmp_path, big["id"], {**RUN, "query": "\n".join(f"| where f{i} == 1" for i in range(150)),
                                               "rows": rows})
    for e in big["evidence"][:20]:
        big = cases.tag(tmp_path, big["id"], e["id"], "true_positive", "confirmed " * 40)
    for e in big["evidence"][20:30]:
        big = cases.tag(tmp_path, big["id"], e["id"], "false_positive")
    data = cases.pdf(big)
    text = _pdf_text(data)
    assert data.count(b"/Type /Page ") > 5 and "host-59" in text and "| where f149 == 1" in text
    pages = [zlib.decompress(m.group(1)).decode("latin-1") for m in re.finditer(rb"stream\n(.*?)\nendstream", data, re.S)]
    n = len(pages)
    assert all(f"Page {i} of {n}" in p for i, p in enumerate(pages, 1))  # each footer lands on its own page
    assert all(p.count("q ") + p.count("q\n") >= p.count(" Q") for p in pages)
    without = _pdf_text(cases.pdf(big, include_false_positives=False))
    assert "host-25" not in without and "host-5" in without
