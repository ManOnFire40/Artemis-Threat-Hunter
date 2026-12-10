"""The documentation PDF: the printable page (no browser needed) and, when Chromium is available, the PDF."""
import os
import re

import pytest

from artemis import docs_pdf
from artemis.exporter import UI_DIR


def test_page_has_cover_contents_every_section_and_screenshot():
    page = docs_pdf.build_html(author="A. Analyst", date="10 December 2026")
    assert page.startswith("<!DOCTYPE html>") and "<title>Artemis Threat Hunter — Documentation</title>" in page
    assert 'class="cover"' in page and "A. Analyst" in page and "10 December 2026" in page
    assert page.count('d="M9 4c7 3 11 8 11 12s-4 9-11 12"') >= 1          # the Artemis bow mark
    docs = (UI_DIR / "docs.html").read_text(encoding="utf-8")
    sections = re.findall(r'<section id="([^"]+)">', docs)
    entries = docs_pdf.toc(docs)
    assert [e["id"] for e in entries] == sections
    for e in entries:
        assert f'href="#{e["id"]}"' in page and f'<section id="{e["id"]}"><h2><span class="num">' in page
    # Every screenshot of the Docs tab is in the PDF, inlined (no file paths left).
    assert page.count('src="data:image/') == len(re.findall(r"<img ", docs)) and 'src="docs/' not in page
    assert "background: var(--bg)" in page                                   # dark pages
    assert 'href="https://youtu.be/q-vSnNs-37o"' in page                     # the video walkthrough link


def test_toc_lists_subsections():
    entries = docs_pdf.toc('<section id="a"><h2>One</h2><h3 id="a1">Sub &amp; more</h3></section>'
                           '<section id="b">\n  <h2>Two</h2></section>')
    assert entries == [{"id": "a", "title": "One", "subs": [("a1", "Sub & more")]},
                       {"id": "b", "title": "Two", "subs": []}]


@pytest.mark.skipif(not os.environ.get("ARTEMIS_CHROMIUM"), reason="needs a Chromium build (ARTEMIS_CHROMIUM)")
def test_renders_a_dark_pdf(tmp_path):
    pytest.importorskip("playwright.sync_api")
    out = docs_pdf.render_pdf(tmp_path / "new" / "docs.pdf", author="A. Analyst", date="10 December 2026")
    data = out.read_bytes()
    assert data.startswith(b"%PDF") and data.count(b"/Type /Page") > 20
