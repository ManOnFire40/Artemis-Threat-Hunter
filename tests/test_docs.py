"""The Docs tab: docs.html content, its screenshots, and how the exporter inlines them for offline use."""
import html as htmllib
import re
from pathlib import Path

import pytest

from artemis.exporter import DOCS_MARK, render_docs, render_html

UI = Path(__file__).resolve().parent.parent / "artemis" / "ui"
DOCS = (UI / "docs.html").read_text(encoding="utf-8")


def test_every_screenshot_exists_and_is_used():
    used = set(re.findall(r'src="docs/([^"]+)"', DOCS))
    on_disk = {p.name for p in (UI / "docs").iterdir()}
    assert used, "the docs should show screenshots"
    assert used == on_disk, f"missing: {used - on_disk}, unused: {on_disk - used}"
    for name in used:
        assert (UI / "docs" / name).stat().st_size > 10_000, f"{name} looks like a placeholder"


def test_images_have_alt_text():
    for tag in re.findall(r"<img[^>]*>", DOCS):
        assert re.search(r'alt="[^"]{8,}"', tag), tag


def test_sections_and_anchors():
    ids = re.findall(r'id="([^"]+)"', DOCS)
    assert len(ids) == len(set(ids)), "duplicate ids"
    sections = re.findall(r'<section id="([^"]+)">\s*<h2>', DOCS)
    assert len(sections) == DOCS.count("<section id="), "every section starts with an h2 (it becomes a TOC entry)"
    for target in re.findall(r'href="#([^"]+)"', DOCS):
        assert target in ids, f"link to missing anchor #{target}"


@pytest.mark.parametrize("term", [
    "KATA 7.1", "KATA 6.1", "5.1, 5.0", "KEDR Expert 8.0", "QRadar", "Splunk", "Elastic", "ES|QL",
    "CrowdStrike", "Cortex XDR", "SentinelOne", "S1QL", "Connect SIEM", "offline", "Sigma", "YARA",
    "My hunts", "Build once", "Rules tab", "Import", "Export hunt sheet", "Copy all", "Zoom",
    "Open data folder", r"content\versions",
    "Microsoft Defender XDR", "Microsoft Sentinel", "IOC hunting", "defanged", "Hunt campaigns", "Hunt sheet",
    "ATT&CK coverage", "Navigator layer", "Compare platforms", "Check a Sigma rule", "Test on sample logs", ".evtx",
    "Sync Sigma rules", "SigmaHQ", "Live connections", "Run", "Export", "Disconnect", "never saved", "disabled",
    "saved search", "detection rule", "Copy sent query",
    "Detection gaps", "Count disabled detections", "Gap report", "Alert only", "Hunt plan", "Data you need",
    "Track as campaign", "Threat group", "Cases", "Save to case", "True positive", "False positive", "Timeline",
    "Report (PDF)", "Report (Markdown)", "Share hunt pack", ".artemis-pack.yaml", "Keep both", "my-cases", "Sync YARA Forge rules", "Use the built-in rules again", "SIEM and EDR connections", "Sigma and YARA rules",
    "Import, export and share hunts", "Analyst", "Tab description", "What do you want to do", "Home | Hunt | Detect | Intel | Investigate", "Find a feature", "Open Artemis on this page", "Small windows", "Appearance", "Terminal green", "High contrast", "SOC navy", "--docs-pdf", "Threat actors", "Group-IB Threat Intelligence", "Pull threat actors", "Import JSON files", "tap.group-ib.com",
    "Video walkthrough", "https://youtu.be/XqqJIdp1LIk",
    "Convert between platforms", "Written for", "Convert to", "Neutral form", "never matches more",
    "Rule library", "Convert and save to", "Convert all of yours to", "Show built-in queries", "Save a copy",
    "vendor-rules",
    "Intel feed", "CISA KEV", "EPSS", "CVE List", "My environment", "Relevant to me", "Build hunt plan", "View source",
    "Fetch the full article", "Huntable", "Threat intel feeds", "--intel-refresh", "--intel-digest", ".artemis-intel.gz",
    "ARTEMIS_NVD_API_KEY", "Import saved feed files",
    "My industry", "My region", "Your industry", "AI assistant (optional)", "Claude", "ChatGPT", "Gemini", "Grok",
    "local model", "ARTEMIS_ANTHROPIC_API_KEY", "What will be sent", "Draft rule with AI", "Write a briefing with AI",
    "Rule quality", "suggested fix", "Backtest first (30 days)", "Exclusions to review", "Monitor deployed rules",
    "false or benign positives", "Black and red",
    "Let AI see my environment", "off by default", "Explain", "Plan it with AI", "Triage hits with AI", "Draft report with AI",
    "Read a threat report with AI", "Fix with AI", "Suggest tuning with AI", "Ask AI about your coverage, cases and intel",
    "hi/open_threats", "osi/vulnerability", "Not in this licence",
    "Scheduled hunts", "--run-scheduled", "Mark as read", "Save new rows to a new case", "ARTEMIS_SPLUNK_TOKEN",
    "Attack simulation", "Atomic Red Team", "Invoke-AtomicTest", "Check my hunt", "Proven (caught)", "Over time",
    "Take today's snapshot", "Numbers (CSV)", "Team sharing", "HISTORY.jsonl", "Keep mine", "Take theirs",
    "Detection-as-code", "artemis-detection/1", "check_detections.py", "GitHub Actions", "Customer POC report",
    "Neutral wording", "VirusTotal", "AbuseIPDB", "Shodan", "never sent", "AWS CloudTrail", "Entra ID", "Okta",
    "Linux hunt", "macOS hunt", "Endpoint OS",
    "Malware", "Import reports", "Analyze a file (static)", "Analyze with AI", "The file itself is never sent",
    "MalwareBazaar", "ThreatFox", "ARTEMIS_ABUSECH_KEY", "Artifacts from the analysis", "Likely malicious",
    "Hunt playbooks", "Ransomware precursors", "Start a run", "Hits found", "Data missing",
    "Detection drift alerts", "Accept as the new baseline", "Read-only dashboard for managers", "Start the link",
    "Reachable from the local network", "Offline bundle for air-gapped SOCs", "artemis-offline/1", "HMAC-SHA256",
    "Analyst roles and audit log", "Viewer", "hash chain", "AUDIT.jsonl", "MITRE D3FEND", "Harden", "Password-protected archive", "infected", "AES-128/256", "malware analysis report with the findings",
])
def test_covers_feature(term):
    assert term.lower() in htmllib.unescape(DOCS).lower()


def test_render_docs_inlines_every_image():
    out = render_docs()
    assert 'src="docs/' not in out
    assert out.count('src="data:image/jpeg;base64,') == len(re.findall(r'src="docs/', DOCS))


def test_render_html_embeds_docs_offline():
    page = render_html({"app": {"name": "x"}})
    assert DOCS_MARK not in page
    assert '<template id="docs-source">' in page and 'id="doc-siem"' in page
    assert not re.search(r'src="(?!data:)', page), "every image must be inlined"


def test_missing_screenshot_is_an_error(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs.html").write_text('<img src="docs/nope.jpg" alt="nothing here">', encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        render_docs(tmp_path)


def test_no_docs_file_renders_empty(tmp_path):
    assert render_docs(tmp_path) == ""
