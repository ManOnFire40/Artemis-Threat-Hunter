"""IOC hunting: parsing pasted indicators and turning them into queries for every target."""
from pathlib import Path

import pytest

from artemis.app import Api
from artemis.ioc import classify, ioc_cards, parse_iocs, refang
from artemis.versions import load_versions

C = Path(__file__).resolve().parent.parent / "content"
V = {v.id: v for v in load_versions(C)}
MD5, SHA1, SHA256 = "a" * 32, "b" * 40, "C" * 64


@pytest.mark.parametrize("text,want", [
    ("hxxps://evil[.]com/x", "https://evil.com/x"), ("1.2.3[.]4", "1.2.3.4"), ("evil(.)com", "evil.com"),
    ("evil[dot]com", "evil.com"), ("hxxp[:]//a.b", "http://a.b"), ("user[at]evil.com", "user@evil.com")])
def test_refang(text, want):
    assert refang(text) == want


@pytest.mark.parametrize("token,kind,value", [
    (MD5, "md5", MD5), (SHA1, "sha1", SHA1), (SHA256, "sha256", SHA256.lower()),
    ("10.0.0.1", "ip", "10.0.0.1"), ("2001:db8::1", "ip", "2001:db8::1"), ("Evil.Example.COM", "domain", "evil.example.com"),
    ("https://evil.com/a?b=c", "url", "https://evil.com/a?b=c"), ("cmd.exe", None, "cmd.exe"),
    ("report.docx", None, "report.docx"), ("hello", None, "hello"), ("999.1.1.1", None, "999.1.1.1")])
def test_classify(token, kind, value):
    assert classify(token) == (kind, value)


def test_parse_dedupes_groups_and_adds_url_hosts():
    s = parse_iocs(f"{MD5}, {MD5.upper()}; 8.8.8.8 hxxp://bad[.]net:8080/p evil.com EVIL.com and cmd.exe")
    assert s.values["md5"] == [MD5] and s.values["ip"] == ["8.8.8.8"]
    assert s.values["url"] == ["http://bad.net:8080/p"] and s.values["domain"] == ["bad.net", "evil.com"]
    assert "cmd.exe" in s.ignored and "and" in s.ignored
    assert s.count() == 5


def test_parse_caps_the_number_of_indicators():
    s = parse_iocs(" ".join(f"10.{i // 65536}.{i // 256 % 256}.{i % 256}" for i in range(5010)))
    assert s.count() == 5000 and s.truncated


def test_cards_for_kata_use_hash_criteria_and_split_long_lists():
    cards = ioc_cards(parse_iocs(f"{SHA256} " + " ".join(f"10.0.0.{i}" for i in range(40))), V["kata_7_1"])
    titles = [c["title"] for c in cards]
    assert titles[0] == "Processes started from a file with a listed SHA256"
    assert cards[0]["query"] == f"SHA256 == '{SHA256.lower()}'" and cards[0]["source"] == "ioc"
    ip_cards = [c for c in cards if c["ioc_kind"] == "ip"]
    assert len(ip_cards) == 2 and all(c["query"] for c in ip_cards)       # 25-condition limit: split in two
    assert sum(c["ioc_count"] for c in ip_cards) == 40 and ip_cards[0]["title"].endswith("(1 of 2)")


def test_cards_on_kusto_and_spl():
    s = parse_iocs("evil.com 1.2.3.4 " + MD5)
    q = {c["title"]: c["query"] for c in ioc_cards(s, V["defender_xdr_kql"])}
    assert q["Connections to listed IP addresses"] == 'DeviceNetworkEvents | where (RemoteIP =~ @"1.2.3.4")'
    assert q["Processes started from a file with a listed MD5"] == f'DeviceProcessEvents | where (MD5 =~ @"{MD5}")'
    assert q["DNS lookups of listed domains"] is None                      # Defender keeps no DNS table
    spl = {c["title"]: c for c in ioc_cards(s, V["splunk_spl"])}
    assert 'QueryName="evil.com" OR QueryName="*.evil.com"' in spl["DNS lookups of listed domains"]["query"]
    assert spl["Files written with a listed MD5"]["query"] is None          # Sysmon 11 has no hash


def test_api_ioc_hunt():
    api = Api()
    res = api.ioc_hunt(f"{SHA1} evil.com", "sentinel_kql")
    assert res["iocs"]["count"] == 2 and len(res["cards"]) == 4
    assert set(res["coverage"]) == set(V) and res["coverage"]["sentinel_kql"]["total"] == 4
    assert "error" in api.ioc_hunt("x", "nope") and "error" in api.ioc_hunt(None, "kata_7_1")
