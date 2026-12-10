"""Sigma lint and the native Sigma evaluator used to test rules on sample logs."""
import base64
import json

import pytest

from artemis.app import Api
from artemis.sigma_check import CheckError, evtx_to_xml, lint, load_events, test_rule as run_test

GOOD = """title: Encoded PowerShell
id: 0b6c6ef6-8f1e-4bd0-9e7b-9a0e2f0c1a11
status: test
description: Encoded command line
author: me
date: 2026-12-09
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\\\\powershell.exe'
  selection_cli:
    CommandLine|contains|windash: ' -enc '
  filter:
    ParentImage|endswith: '\\\\explorer.exe'
  condition: all of selection_* and not filter
falsepositives:
  - Admin scripts
level: high
"""


def rule(detection: str, logsource="  category: process_creation\n  product: windows\n") -> str:
    return f"title: t\nlogsource:\n{logsource}detection:\n{detection}"


def ev(**kw):
    return load_events("x.json", json.dumps(kw))[0]


def test_clean_rule_has_no_issue():
    assert lint(GOOD) == []


@pytest.mark.parametrize("text,level,needle", [
    ("title: [", "error", "YAML"),
    ("- a", "error", "mapping"),
    (rule("  sel:\n    Image|endswidth: a\n  condition: sel\n"), "error", "unknown modifier 'endswidth'"),
    (rule("  sel:\n    Image: a\n  condition: sel and other\n"), "error", "no such selection"),
    (rule("  sel:\n    Image: a\n  condition: sel and (\n"), "error", "condition"),
    (rule("  sel:\n    Image|re: '(a'\n  condition: sel\n"), "error", "regular expression"),
    (rule("  sel:\n    Image: a\n  unused:\n    Image: b\n  condition: sel\n"), "warning", "not used"),
    (GOOD.replace("status: test", "status: production"), "warning", "status"),
    (GOOD.replace("level: high", "level: severe"), "warning", "level"),
    (GOOD.replace("date: 2026-12-09", "date: 2026/12/09"), "warning", "YYYY-MM-DD"),
    (GOOD.replace("attack.t1059.001", "attack.T1059.001"), "warning", "lower case"),
    (GOOD.replace("  - attack.t1059.001\n", ""), "warning", "no ATT&CK technique tag"),
    (GOOD.replace("id: 0b6c6ef6-8f1e-4bd0-9e7b-9a0e2f0c1a11", "id: 12"), "warning", "not a UUID"),
    (GOOD.replace("  product: windows\n", "  product: linux\n"), "hint", "Windows rules only"),
])
def test_lint_finds(text, level, needle):
    issues = lint(text)
    assert any(i["level"] == level and needle in i["message"] for i in issues), issues


def test_lint_reports_the_line():
    text = rule("  sel:\n    Image|endswidth: a\n  condition: sel\n")
    issue = next(i for i in lint(text) if "endswidth" in i["message"])
    assert text.splitlines()[issue["line"] - 1].strip().startswith("Image|endswidth")


def test_good_rule_on_xml_respects_scope_filters_and_windash():
    xml = """<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID>
<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>pc1</Computer></System><EventData>
<Data Name="Image">C:\\Windows\\powershell.exe</Data><Data Name="CommandLine">powershell /enc SQBFAFgA</Data>
<Data Name="ParentImage">C:\\Windows\\cmd.exe</Data></EventData></Event>
<Event><System><EventID>1</EventID></System><EventData><Data Name="Image">C:\\x\\powershell.exe</Data>
<Data Name="CommandLine">powershell -enc AAA</Data><Data Name="ParentImage">C:\\Windows\\explorer.exe</Data></EventData></Event>
<Event><System><EventID>3</EventID></System><EventData><Data Name="Image">C:\\x\\powershell.exe</Data>
<Data Name="CommandLine">powershell -enc AAA</Data></EventData></Event></Events>"""
    res = run_test(GOOD, load_events("s.xml", xml))
    assert (res["checked"], res["in_scope"], res["matched"]) == (3, 2, 1)
    assert res["matches"][0]["index"] == 1 and res["matches"][0]["selections"] == ["selection_cli", "selection_img"]
    assert res["matches"][0]["fields"]["Computer"] == "pc1"


def test_json_lines_winlogbeat_and_security_4688_alias():
    text = json.dumps({"winlog": {"event_id": 1, "event_data": {"Image": "C:\\a\\powershell.exe",
                                                                "CommandLine": "powershell -enc x"}}}) + "\n" + \
        json.dumps({"EventID": 4688, "NewProcessName": "C:\\powershell.exe", "CommandLine": "powershell -enc x"})
    res = run_test(GOOD, load_events("s.json", text))
    assert res["matched"] == 2


@pytest.mark.parametrize("det,event,hit", [
    ("  sel:\n    CommandLine: '*whoami*'\n  condition: sel\n", {"CommandLine": "C:\\WHOAMI /all"}, True),
    ("  sel:\n    CommandLine|cased: 'Whoami'\n  condition: sel\n", {"CommandLine": "whoami"}, False),
    ("  sel:\n    CommandLine: 'a\\*b'\n  condition: sel\n", {"CommandLine": "axb"}, False),
    ("  sel:\n    CommandLine: 'a\\*b'\n  condition: sel\n", {"CommandLine": "a*b"}, True),
    ("  sel:\n    CommandLine|contains|all: [a, b]\n  condition: sel\n", {"CommandLine": "xa yb"}, True),
    ("  sel:\n    CommandLine|contains|all: [a, z]\n  condition: sel\n", {"CommandLine": "xa yb"}, False),
    ("  sel:\n    CommandLine|re|i: '^C:.*EXE$'\n  condition: sel\n", {"CommandLine": "c:\\a.exe"}, True),
    ("  sel:\n    DestinationIp|cidr: 10.0.0.0/8\n  condition: sel\n", {"DestinationIp": "10.2.3.4"}, True),
    ("  sel:\n    DestinationPort|gte: 1024\n  condition: sel\n", {"DestinationPort": "443"}, False),
    ("  sel:\n    ParentImage|exists: false\n  condition: sel\n", {"Image": "x"}, True),
    ("  sel:\n    ParentImage: null\n  condition: sel\n", {"ParentImage": ""}, True),
    ("  sel:\n    - Image: a\n    - Image: b\n  condition: sel\n", {"Image": "B"}, True),
    ("  keywords:\n    - mimikatz\n  condition: keywords\n", {"Message": "ran Mimikatz.exe"}, True),
    ("  s1:\n    Image: a\n  s2:\n    Image: b\n  condition: 1 of s*\n", {"Image": "b"}, True),
    ("  s1:\n    Image: a\n  s2:\n    Image: b\n  condition: all of them\n", {"Image": "b"}, False),
    ("  s1:\n    Image: a\n  condition: not s1\n", {"Image": "b"}, True),
])
def test_evaluator(det, event, hit):
    assert run_test(rule(det, "  product: windows\n"), [ev(**event)])["matched"] == int(hit)


def test_base64_and_base64offset():
    cmd = "IEX (New-Object Net.WebClient)"
    plain = base64.b64encode(("xx" + cmd).encode("utf-16-le")).decode()
    det = "  sel:\n    CommandLine|wide|base64offset|contains: 'New-Object'\n  condition: sel\n"
    assert run_test(rule(det, "  product: windows\n"), [ev(CommandLine=f"powershell -e {plain}")])["matched"] == 1
    exact = base64.b64encode(b"whoami").decode()
    det2 = "  sel:\n    CommandLine|base64|contains: 'whoami'\n  condition: sel\n"
    assert run_test(rule(det2, "  product: windows\n"), [ev(CommandLine=f"x {exact} y")])["matched"] == 1


def test_service_logsource_scope():
    r = rule("  sel:\n    EventID: 4625\n  condition: sel\n", "  product: windows\n  service: security\n")
    events = load_events("x.json", json.dumps([{"EventID": 4625, "Channel": "Security"},
                                               {"EventID": 4625, "Channel": "System"}]))
    res = run_test(r, events)
    assert (res["in_scope"], res["matched"]) == (1, 1)


def test_bad_samples_and_evtx_off_windows():
    with pytest.raises(CheckError):
        load_events("x.json", "")
    with pytest.raises(CheckError):
        load_events("x.json", "{bad\n{worse")
    with pytest.raises(CheckError):
        load_events("x.xml", "<Event><unclosed></Event>")

    class R:
        returncode, stdout, stderr = 0, "<Events><Event><System><EventID>1</EventID></System></Event></Events>", ""
    assert "<EventID>1" in evtx_to_xml("a.evtx", runner=lambda *a, **k: R())


def test_api_sigma_lint_and_test(tmp_path):
    sample = tmp_path / "s.json"
    sample.write_text(json.dumps({"EventID": 1, "Image": "C:\\powershell.exe", "CommandLine": "x -enc y"}),
                      encoding="utf-8")
    api = Api(dialog=lambda kind, name="": [str(sample)])
    assert api.sigma_lint(GOOD) == {"issues": []}
    res = api.sigma_test(GOOD)
    assert res["matched"] == 1 and res["files"] == ["s.json"]
    res = api.sigma_test(GOOD, [{"name": "p", "text": '{"EventID": 1, "Image": "x"}'}])
    assert res["matched"] == 0 and res["checked"] == 1
    assert "error" in api.sigma_test(GOOD, [{"name": "p", "text": ""}])
