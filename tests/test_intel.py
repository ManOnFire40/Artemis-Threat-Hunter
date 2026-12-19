"""Intel feed: parsers, mapping to techniques, priority, the offline store, refresh and the API."""
import gzip
import io
import json
import zipfile
from datetime import date
from pathlib import Path

import pytest

from artemis import intel_feeds as feeds
from artemis import intel_map as imap
from artemis import intel_store as store
from artemis import intel_text as itext
from artemis.app import Api

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "intel"
CONTENT = ROOT / "content"


def m():
    return imap.load_map(str(CONTENT))


def fix(name) -> bytes:
    return (FIX / name).read_bytes()


# ---------------------------------------------------------------------------------------------- text and feeds

def test_rss_parse_and_safe_blocks():
    parsed = itext.parse_feed(fix("sample-feed.xml"))
    assert parsed["title"].startswith("Example Threat Research")
    assert len(parsed["items"]) == 3
    first = parsed["items"][0]
    assert first["published"] == "2026-12-16T09:30:00Z" and first["author"] == "Example Research Team"
    blocks, links = itext.html_blocks(first["content_html"], first["link"])
    kinds = [b["t"] for b in blocks]
    assert "h" in kinds and "li" in kinds and "pre" in kinds
    text = itext.blocks_text(blocks)
    assert "never runs" not in text and "<script" not in text        # scripts dropped, nothing kept as HTML
    assert "https://research.example.org/2026/12/sample-appendix/" in links


def test_atom_parse_and_refuses_entities():
    parsed = itext.parse_feed(fix("sample-atom.xml"))
    assert parsed["items"][0]["link"] == "https://cert.example.org/notes/sample-1"
    assert parsed["items"][0]["categories"] == ["advisory"]
    evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><rss><channel><item><title>&a;</title></item></channel></rss>'
    with pytest.raises(itext.FeedError):
        itext.parse_feed(evil)
    with pytest.raises(itext.FeedError):
        itext.parse_feed(b"<html><body>not a feed</body></html>")


def test_article_extraction_prefers_article_and_skips_navigation():
    html = ("<html><head><title>Page title</title></head><body><nav><p>Home About Contact Subscribe now please</p></nav>"
            "<article><h1>Real heading</h1>" + "<p>" + "Body text of the article that is long enough. " * 20 + "</p></article>"
            "<footer><p>Copyright notice that is long enough to be a paragraph on its own.</p></footer></body></html>")
    blocks, links, title = itext.article_blocks(html, "https://example.org/a")
    text = itext.blocks_text(blocks)
    assert title == "Page title" and "Real heading" in text and "Copyright" not in text and "Subscribe" not in text


def test_dates():
    assert itext.parse_date("Wed, 16 Dec 2026 09:30:00 +0100") == "2026-12-16T08:30:00Z"
    assert itext.parse_date("2026-12-16") == "2026-12-16T00:00:00Z"
    assert itext.parse_date("not a date") == ""


# ---------------------------------------------------------------------------------------------- parsers

def test_parse_kev_and_cve5_and_nvd():
    kv = feeds.parse_kev(json.loads(fix("kev-sample.json")))
    assert kv["CVE-2024-3400"]["ransomware"] == "Known" and kv["CVE-2024-3400"]["due"] == "2026-12-22"
    rec = feeds.parse_cve5(json.loads(fix("cve5-sample.json")))
    assert rec["id"] == "CVE-2026-99002" and rec["vendor"] == "Example Corp" and rec["cwes"] == ["CWE-22"]
    assert rec["cvss"]["score"] == 9.8 and rec["published"] == "2026-12-16T09:00:00Z"
    assert feeds.parse_cve5(json.loads(fix("cve5-rejected.json"))) is None
    nvd = feeds.parse_nvd(json.loads(fix("nvd-sample.json")))
    assert nvd[0]["cvss"] == {"score": 7.8, "severity": "High", "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                              "version": "3.1", "source": "nvd"}
    assert nvd[0]["vendor"] == "microsoft" and nvd[0]["cpes"]


def test_parse_attack_campaigns_and_groups():
    items, groups = feeds.parse_attack(json.loads(fix("attack-sample.json")))
    assert groups["source"] == "mitre-attack 99.0"
    assert groups["groups"] == [{"id": "G0007", "name": "APT28", "aliases": ["Fancy Bear"], "techniques": ["T1003.001"]}]
    c = items[0]
    assert c["id"] == "attack:C9999" and c["listed"] == ["T1059.001"] and c["listed_actors"][0]["name"] == "APT28"
    assert "Citation" not in c["summary"] and "(https://" not in c["summary"]


def test_parse_otx_and_misp():
    p = feeds.parse_otx(json.loads(fix("otx-sample.json")))[0]
    assert p["listed"] == ["T1574.002", "T1105"] and p["cves_listed"] == ["CVE-2024-3400"] and "update-check.example.com" in p["ioc_text"]
    e = feeds.parse_misp(json.loads(fix("misp-sample.json")), "https://misp.example.org")[0]
    assert e["listed"] == ["T1490"] and e["adversary"] == "Wizard Spider" and e["url"].endswith("/events/view/42")
    assert "203.0.113.10" in e["ioc_text"] and e["cves_listed"] == ["CVE-2024-3400"]


def test_cvelist_zip_filter():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("deltaCves/CVE-2026-99002.json", fix("cve5-sample.json"))
        z.writestr("deltaCves/CVE-2026-99003.json", fix("cve5-rejected.json"))
    got = feeds.parse_cvelist_zip(buf.getvalue(), lambda r: True)
    assert [r["id"] for r in got] == ["CVE-2026-99002"]


# ---------------------------------------------------------------------------------------------- mapping

def test_cve_mapping_infers_and_adds_follow_on():
    rec = feeds.parse_cve5(json.loads(fix("cve5-sample.json")))
    techs, classes = imap.cve_techniques(m(), rec)
    by = {t["id"]: t["how"] for t in techs}
    assert "edge" in classes and by["T1190"] == "inferred" and by["T1505.003"] == "inferred"
    assert by["T1059.001"] == "follow-on"
    lpe = feeds.parse_nvd(json.loads(fix("nvd-sample.json")))[0]
    techs, classes = imap.cve_techniques(m(), lpe)
    assert "local" in classes and techs[0]["id"] == "T1068"


def test_news_mapping_actors_keywords_iocs():
    parsed = itext.parse_feed(fix("sample-feed.xml"))
    entries = feeds.rss_entries({"id": "sample", "name": "Sample"}, parsed, 3650)
    item, blocks, _ = entries[0]
    profiles = [{"id": "G0016", "name": "APT29", "aliases": ["Cozy Bear", "NOBELIUM"], "techniques": ["T1078"]},
                {"id": "G9", "name": "Gold", "aliases": [], "techniques": []}]
    matcher = imap.ActorMatcher(profiles, m()["alias_stoplist"])
    out = feeds.enrich(item, m(), matcher, itext.blocks_text(blocks))
    ids = {t["id"]: t["how"] for t in out["techniques"]}
    assert ids["T1059.001"] == "named" and ids["T1003.001"] == "named" and ids["T1566.001"] == "keyword"
    assert ids["T1574.001"] == "keyword" and ids["T1053.005"] == "named"
    assert [a["name"] for a in out["actors"]] == ["APT29"]                  # "Gold" is a stop-listed alias
    assert out["ioc_count"] >= 3 and "update-check.example.com" in out["iocs"]
    assert "research.example.org" not in out["iocs"]                       # plain domains in text are not IOCs
    roundup = feeds.enrich(entries[2][0], m(), matcher, itext.blocks_text(entries[2][1]))
    assert roundup["techniques"] == [] and roundup["ioc_count"] == 0


def test_sigma_cve_index():
    idx = imap.sigma_cve_index([{"title": "Exploit CVE-2023-1234", "tags": []},
                                {"title": "x", "tags": ["attack.t1190", "cve.2024-3400"]}])
    assert set(idx) == {"CVE-2023-1234", "CVE-2024-3400"}


# ---------------------------------------------------------------------------------------------- store and priority

def test_config_validation_and_products(tmp_path):
    cfg = store.load_config(tmp_path, m())
    assert cfg["sources"]["kev"] and not cfg["sources"]["otx"] and cfg["rss"]
    cfg = store.save_config(tmp_path, m(), {"products": "Palo Alto Networks PAN-OS\n# comment\n\nFortinet FortiOS",
                                            "watch_actors": ["APT28"], "sources": {"otx": True}})
    assert cfg["products"] == ["Palo Alto Networks PAN-OS", "Fortinet FortiOS"] and cfg["sources"]["otx"]
    with pytest.raises(ValueError):
        store.save_config(tmp_path, m(), {"rss": [{"name": "x", "url": "http://insecure.example.org/feed"}]})
    with pytest.raises(ValueError):
        store.save_config(tmp_path, m(), {"sources": {"nope": True}})
    cfg = store.save_config(tmp_path, m(), {"rss": [{"name": "Mine", "url": "https://example.org/feed.xml"}]})
    assert [f["name"] for f in cfg["rss"]][-1] == "Mine"
    assert "api" not in json.dumps(json.loads((tmp_path / "intel" / "config.json").read_text())).lower().replace("apiv", "")
    assert store.products_from_csv("Vendor,Product,Host\nMicrosoft,Exchange Server,mx1\nCitrix,NetScaler,ns1\n") == [
        "Microsoft Exchange Server", "Citrix NetScaler"]


def test_priority_reasons():
    rec = {"id": "CVE-2024-3400", "kind": "cve", "vendor": "Palo Alto Networks", "product": "PAN-OS",
           "cvss": {"score": 10.0, "severity": "Critical"}, "techniques": [{"id": "T1190", "how": "inferred"}],
           "published": "2024-04-12T00:00:00Z"}
    ctx = {"kev": {"CVE-2024-3400": {"date_added": "2024-04-12", "ransomware": "Known"}},
           "epss": {"CVE-2024-3400": (0.94, 0.999)}, "products": ["Palo Alto Networks PAN-OS"], "watch": [],
           "cve_rules": {"CVE-2024-3400"}}
    s, reasons, rel = store.score(rec, ctx)
    assert s == 100 and rel and reasons[0].startswith("Matches") and any("ransomware" in r for r in reasons)
    s2, _, rel2 = store.score(rec, {**ctx, "products": ["Fortinet FortiOS"]})
    assert s2 < s and not rel2 or s2 >= 60
    news = {"id": "news:x", "kind": "news", "title": "t", "summary": "", "techniques": [], "actors": [{"id": "G0007", "name": "APT28"}],
            "cves": ["CVE-2024-3400"]}
    s3, r3, rel3 = store.score(news, {**ctx, "watch": ["apt28"]})
    assert rel3 and r3[0].startswith("Names APT28")


def test_prune_keeps_recent_kev(tmp_path):
    store.save_cves(tmp_path, {"CVE-2020-0001": {"id": "CVE-2020-0001", "kind": "cve", "published": "2020-01-01T00:00:00Z"},
                               "CVE-2020-0002": {"id": "CVE-2020-0002", "kind": "cve", "published": "2020-01-01T00:00:00Z"}})
    from datetime import datetime, timezone
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    store._write(store.intel_dir(tmp_path) / "kev.json", {"CVE-2020-0002": {"date_added": today}})
    n = store.prune(tmp_path, {"cve": 30, "news": 90, "campaign": 365})
    assert n["cve"] == 1 and list(store.cves(tmp_path)) == ["CVE-2020-0002"]


def test_read_state_and_visit(tmp_path):
    assert store.visit(tmp_path) == ""
    assert store.visit(tmp_path) != ""
    assert store.mark_read(tmp_path, ["CVE-2024-3400", "../bad"]) == 1
    assert "CVE-2024-3400" in store.read_map(tmp_path)


# ---------------------------------------------------------------------------------------------- refresh with a fake network

class FakeResp:
    def __init__(self, body: bytes, status=200, headers=None, url=""):
        self._b, self.status, self.headers, self.url = body, status, headers or {}, url

    def read(self, n=-1):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_network(routes, seen=None):
    def opener(req):
        url = req.full_url
        if seen is not None:
            seen.append((url, dict(req.header_items())))
        for prefix, body in routes.items():
            if url.startswith(prefix):
                if isinstance(body, Exception):
                    raise body
                return FakeResp(body, headers={"ETag": '"abc"'}, url=url)
        import urllib.error
        raise urllib.error.HTTPError(url, 404, "not found", {}, None)
    return opener


def test_refresh_end_to_end_with_fake_network(tmp_path):
    import urllib.error
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as z:
        z.writestr("deltaCves/CVE-2026-99002.json", fix("cve5-sample.json"))
    store.save_config(tmp_path, m(), {"sources": {"nvd": False}, "rss": [{"id": "sample", "name": "Sample", "url": "https://feeds.example.org/rss"}]})
    cfg = store.load_config(tmp_path, m())
    for f in cfg["rss"]:
        if f["id"] != "sample":
            f["enabled"] = False
    store.save_config(tmp_path, m(), {"rss": [{k: f[k] for k in ("id", "name", "url", "enabled")} for f in cfg["rss"]]})
    seen = []
    routes = {
        feeds.KEV_URLS[0]: urllib.error.URLError("blocked"),        # cisa.gov unreachable: the GitHub mirror is used
        feeds.KEV_URLS[1]: fix("kev-sample.json"),
        feeds.EPSS_URL: gzip.compress(fix("epss-sample.csv")),
        "https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-16": zbuf.getvalue(),
        feeds.ATTACK_URL: fix("attack-sample.json"),
        "https://feeds.example.org/rss": fix("sample-feed.xml"),
    }
    r = feeds.Refresh(tmp_path, CONTENT, {}, fake_network(routes, seen), today=date(2026, 12, 17),
                      profiles=[{"id": "G0016", "name": "APT29", "aliases": [], "techniques": ["T1078"]}])
    res = r.run()
    ok = {k: v for k, v in res["results"].items()}
    assert ok["kev"]["ok"] and ok["epss"]["ok"] and ok["cvelist"]["ok"] and ok["attack"]["ok"] and ok["rss:sample"]["ok"], ok
    assert "CVE-2024-3400" in store.cves(tmp_path) and "CVE-2026-99002" in store.cves(tmp_path)
    assert store.epss(tmp_path)["scores"]["CVE-2024-3400"][0] == pytest.approx(0.9432)
    its = store.items(tmp_path)
    assert "attack:C9999" in its and sum(1 for i in its.values() if i["kind"] == "news") == 3
    assert store.attack_groups(tmp_path)["groups"][0]["id"] == "G0007"
    assert store.source_state(tmp_path, "cvelist")["last_day"] == "2026-12-16"
    assert not any("If-None-Match" in str(h) for u, h in seen if u.startswith(feeds.KEV_URLS[1]))
    # second run: conditional requests carry the ETag; nothing new is added
    seen.clear()
    res2 = feeds.Refresh(tmp_path, CONTENT, {}, fake_network(routes, seen), today=date(2026, 12, 17)).run()
    assert res2["results"]["rss:sample"]["added"] == 0
    assert any(h.get("If-none-match") == '"abc"' for u, h in seen if u.startswith(feeds.ATTACK_URL))


def test_refresh_sources_fail_on_their_own(tmp_path):
    store.save_config(tmp_path, m(), {"sources": {k: k in ("kev", "otx") for k in store.SOURCES}})
    res = feeds.Refresh(tmp_path, CONTENT, {}, fake_network({}), today=date(2026, 12, 17)).run()
    assert not res["results"]["kev"]["ok"] and "OTX API key" in res["results"]["otx"]["error"]


def test_otx_and_misp_send_keys_only_to_their_host(tmp_path):
    store.save_config(tmp_path, m(), {"sources": {k: k in ("otx", "misp") for k in store.SOURCES}})
    seen = []
    routes = {"https://otx.alienvault.com/api/v1/pulses/subscribed": fix("otx-sample.json"),
              "https://misp.example.org/events/restSearch": fix("misp-sample.json")}
    res = feeds.Refresh(tmp_path, CONTENT, {"otx": "otx-secret", "misp": "misp-secret", "misp_url": "https://misp.example.org"},
                        fake_network(routes, seen), today=date(2026, 12, 17)).run()
    assert res["results"]["otx"]["ok"] and res["results"]["misp"]["ok"], res
    for url, h in seen:
        hv = json.dumps(h)
        if url.startswith("https://otx."):
            assert "otx-secret" in hv and "misp-secret" not in hv
        else:
            assert "misp-secret" in hv and "otx-secret" not in hv
    its = store.items(tmp_path)
    assert its["otx:6578a1b2c3d4e5f6a7b8c9d0"]["ioc_count"] >= 2
    assert not any("secret" in p.read_text() for p in (tmp_path / "intel").glob("*.json"))


def test_http_redirect_is_refused():
    def opener(req):
        return FakeResp(b"x", url="http://evil.example.org/")
    with pytest.raises(feeds.FeedError):
        feeds.Fetcher(opener).get("https://feeds.example.org/x")
    with pytest.raises(feeds.FeedError):
        feeds.Fetcher(opener).get("http://feeds.example.org/x")


# ---------------------------------------------------------------------------------------------- API

def api_with_feed(tmp_path):
    data = tmp_path / "data"
    for sub in ("my-hunts", "my-yara", "my-sigma"):
        (data / sub).mkdir(parents=True, exist_ok=True)
    picks = {"n": 0}

    def dialog(kind, name=""):
        if kind == "open_many":
            return [str(FIX / n) for n in ("kev-sample.json", "cve5-sample.json", "sample-feed.xml", "otx-sample.json",
                                           "misp-sample.json", "attack-sample.json", "nvd-sample.json", "epss-sample.csv")]
        picks["n"] += 1
        return str(tmp_path / (name or f"out{picks['n']}"))
    api = Api(data_dir=data, dialog=dialog)
    res = api.intel_import_files()
    assert all("error" not in f for f in res["files"]), res
    return api, data


def test_api_import_list_get(tmp_path):
    api, data = api_with_feed(tmp_path)
    lst = api.intel_list("splunk_spl", {"days": 0})
    assert "error" not in lst, lst
    kinds = lst["counts"]
    assert kinds["cve"] >= 3 and kinds["news"] == 3 and kinds["campaign"] >= 3
    top = lst["items"][0]
    assert top["id"] == "CVE-2024-3400" and top["kev"] and top["ransomware"] and top["epss"] > 0.9
    only_news = api.intel_list("splunk_spl", {"days": 0, "kind": "news", "q": "lsass"})
    assert [r["title"] for r in only_news["items"]] == ["Sample: intrusion chain from a phishing attachment to LSASS dumping"]
    it = api.intel_get(top["id"], "splunk_spl")
    assert it["kev"]["due"] == "2026-12-22" and it["epss"]["score"] > 0.9 and it["can_plan"]
    assert any(r["id"].startswith("news:") for r in it["related"])            # the sample advisory names it
    news_id = only_news["items"][0]["id"]
    n = api.intel_get(news_id, "splunk_spl")
    assert n["article"]["blocks"] and n["can_plan"] and n["ioc_counts"]
    assert api.intel_list("splunk_spl", {"days": 0, "unread": True, "kind": "news"})["total"] == 3
    api.intel_mark_read([news_id])
    assert api.intel_list("splunk_spl", {"days": 0, "unread": True, "kind": "news"})["total"] == 2
    roundup = [r for r in api.intel_list("splunk_spl", {"days": 0, "kind": "news"})["items"] if "roundup" in r["title"]][0]
    g = api.intel_get(roundup["id"], "splunk_spl")
    assert not g["can_plan"] and "nothing to hunt" in g["plan_note"]


def test_api_relevance_follows_my_environment(tmp_path):
    api, data = api_with_feed(tmp_path)
    api.intel_settings({"products": ["Example Gateway"], "watch_actors": ["Lazarus Group"]})
    rel = api.intel_list("splunk_spl", {"days": 0, "relevant": True})
    ids = [r["id"] for r in rel["items"]]
    assert "CVE-2026-99002" in ids and "otx:6578a1b2c3d4e5f6a7b8c9d0" in ids


def test_hunt_plan_from_cve_news_and_campaign(tmp_path):
    api, data = api_with_feed(tmp_path)
    rule = ("title: Sample exploit of CVE-2024-3400\nid: 0c4a8d1e-0000-4000-8000-000000003400\nstatus: test\n"
            "tags:\n  - attack.execution\n  - attack.t1059.001\n  - cve.2024-3400\nlogsource:\n  category: process_creation\n"
            "  product: windows\ndetection:\n  sel:\n    CommandLine|contains: 'sample-cve-2024-3400-marker'\n  condition: sel\nlevel: high\n")
    saved = api.save_sigma(rule, ["T1059.001"])
    assert "error" not in saved, saved
    it = api.intel_get("CVE-2024-3400", "splunk_spl")
    assert it["rules"] and it["rules"][0]["converts"]
    plan = api.hypothesis_build("splunk_spl", None, None, "CVE-2024-3400")
    assert "error" not in plan, plan
    assert plan["title"].startswith("Has CVE-2024-3400 (Palo Alto Networks PAN-OS) been exploited")
    assert "since 2026-12-15" in plan["statement"]
    assert plan["steps"][0]["why"].startswith("Sigma rule written for CVE-2024-3400")
    assert "sample-cve-2024-3400-marker" in plan["steps"][0]["card"]["query"]
    assert plan["intel"]["id"] == "CVE-2024-3400" and any("patched" in c for c in plan["checks"])
    news = [r for r in api.intel_list("splunk_spl", {"days": 0, "kind": "news"})["items"] if "LSASS" in r["title"]][0]
    p2 = api.hypothesis_build("splunk_spl", None, None, news["id"])
    assert p2["steps"][0]["technique_id"] == "IOC" and any(s["technique_id"] == "T1003.001" for s in p2["steps"])
    assert p2["title"].startswith("Is the activity in")
    out = api.hypothesis_save("splunk_spl", None, None, "Edited.", news["id"])
    md = Path(out["path"]).read_text(encoding="utf-8")
    assert "From the Intel feed:" in md and "Edited." in md and "```" in md
    p3 = api.hypothesis_build("splunk_spl", None, None, "attack:C9999")
    assert "error" not in p3 and any(s["technique_id"] == "T1059.001" for s in p3["steps"])


def test_case_digest_pack_and_attack_groups(tmp_path):
    api, data = api_with_feed(tmp_path)
    c = api.intel_case("CVE-2024-3400", "splunk_spl")
    assert c["case"]["name"].startswith("Intel: Palo Alto Networks PAN-OS")
    md = api.intel_digest("splunk_spl", "md", {"days": 0}, 5)
    assert Path(md["path"]).read_text(encoding="utf-8").startswith("# Intel digest")
    pdf = api.intel_digest("splunk_spl", "pdf", {"days": 0}, 5)
    assert Path(pdf["path"]).read_bytes()[:5] == b"%PDF-"
    pack = api.intel_pack_export()
    data2 = tmp_path / "other"
    (data2 / "my-hunts").mkdir(parents=True)
    api2 = Api(data_dir=data2, dialog=lambda kind, name="": [pack["path"]] if kind == "open_many" else None)
    got = api2.intel_import_files()
    assert got["files"][0]["kind"] == "pack"
    assert api2.intel_list("splunk_spl", {"days": 0})["total"] == api.intel_list("splunk_spl", {"days": 0})["total"]
    # the ATT&CK refresh adds techniques to the built-in APT28 profile
    apt28 = next(p for p in api._actor_profiles() if p["id"] == "G0007")
    assert "T1003.001" in apt28["techniques"]


def test_session_keys_are_never_returned(tmp_path):
    api = Api(data_dir=tmp_path)
    info = api.intel_set_keys({"otx": "very-secret-key"})
    assert info["keys"]["otx"] == "session" and "very-secret-key" not in json.dumps(info)
    assert "error" in api.intel_set_keys({"misp_url": "http://plain.example.org"})
    info = api.intel_set_keys({"otx": ""})
    assert info["keys"]["otx"] == ""


def test_open_link_only_for_item_links(tmp_path, monkeypatch):
    api, data = api_with_feed(tmp_path)
    opened = []
    import webbrowser
    monkeypatch.setattr(webbrowser, "open", lambda url, new=0: opened.append(url) or True)
    news = [r for r in api.intel_list("splunk_spl", {"days": 0, "kind": "news"})["items"] if "LSASS" in r["title"]][0]
    it = api.intel_get(news["id"], "splunk_spl")
    assert api.intel_open_link(news["id"], it["url"]) == {"ok": True}
    assert "error" in api.intel_open_link(news["id"], "https://somewhere-else.example.org/")
    assert opened == [it["url"]]


def test_fetch_full_article(tmp_path):
    api, data = api_with_feed(tmp_path)
    news = [r for r in api.intel_list("splunk_spl", {"days": 0, "kind": "news"})["items"] if "CVE-2024-3400" in r["title"]][0]
    page = ("<html><body><article><h1>Advisory</h1><p>" + "The attackers used Kerberoasting and created a scheduled task. " * 10 +
            "</p></article></body></html>").encode()
    api._live_opener = lambda req: FakeResp(page, url=req.full_url)
    res = api.intel_article(news["id"], True)
    assert res["article"]["fetched"] and "Kerberoasting" in itext.blocks_text(res["article"]["blocks"])
    it = api.intel_get(news["id"], "splunk_spl")
    assert any(t["id"] == "T1558.003" for t in it["techniques"])


def test_fetch_article_blocked_site_falls_back_to_the_summary(tmp_path):
    import urllib.error
    api, data = api_with_feed(tmp_path)
    news = [r for r in api.intel_list("splunk_spl", {"days": 0, "kind": "news"})["items"] if "CVE-2024-3400" in r["title"]][0]
    seen = []

    def refuse(req):
        seen.append(dict((k.lower(), v) for k, v in req.header_items()))
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)
    api._live_opener = refuse
    res = api.intel_article(news["id"], True)
    assert "blocks automated readers (403)" in res["error"] and "View source" in res["error"] and "API key" not in res["error"]
    assert seen[0]["user-agent"].startswith("Mozilla/5.0") and "Artemis" in seen[0]["user-agent"]
    assert "accept-language" in seen[0]
    it = api.intel_get(news["id"], "splunk_spl")
    assert it["summary"] and not (it.get("article") or {}).get("fetched")   # the feed summary is still there


def test_feed_403_mentions_the_key_only_when_one_was_sent():
    import urllib.error

    def refuse(req):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)
    with pytest.raises(feeds.FeedError, match="API key"):
        feeds.Fetcher(refuse).get("https://otx.example.org/x", headers={"X-OTX-API-KEY": "k"})
    with pytest.raises(feeds.FeedError) as e:
        feeds.Fetcher(refuse).get("https://news.example.org/feed")
    assert "API key" not in str(e.value) and e.value.status == 403


def test_gap_analysis_saves_deployed_coverage(tmp_path):
    api = Api(data_dir=tmp_path)
    api.gap_analyze("splunk_spl", [{"name": "r", "techniques": ["T1059.001"], "enabled": True}])
    assert store.deployed(tmp_path) == {"T1059.001"}


def test_cli_refresh_rejects_unknown_source(capsys):
    from artemis.__main__ import main
    assert main(["--intel-refresh", "--intel-only", "nope"]) == 2


# ---------------------------------------------------------------------------------------------- Group-IB TI

GIB = "https://tap.group-ib.com/api/v2"


def test_parse_gib_open_threat_and_vulnerability():
    item, blocks = feeds.parse_gib_open_threat(json.loads(fix("gib-open-threats.json"))["items"][0])
    assert item["kind"] == "news" and item["source"] == "gib" and item["url"] == "https://research.example.org/bluefinch"
    assert "Example Research" in item["source_label"] and item["adversary"] == "Fictional Spider"
    assert "bluefinch-c2.example" in item["ioc_text"] and item["cves_listed"] == ["CVE-2026-99002"]
    assert any("LSASS" in b["text"] for b in blocks)
    recs = feeds.parse_gib_vulnerability(json.loads(fix("gib-vulnerability.json"))["items"][0])
    assert [r["id"] for r in recs] == ["CVE-2026-99010", "CVE-2026-99011"]
    r = recs[0]
    assert r["cvss"]["score"] == 9.8 and r["cvss"]["severity"] == "Critical" and r["sources"] == ["gib"]
    assert r["gib_in_wild"] and "seen in the wild" in r["summary"] and "2 public exploits" in r["summary"]
    assert r["refs"][0] == "https://advisories.example.org/2026-0042" and all(x.startswith("https://") for x in r["refs"])
    assert r["products"] == ["Example Corp example gateway"]
    assert feeds.parse_gib_vulnerability({"id": "NO-CVE", "cveList": []}) == []
    assert feeds.parse_gib_open_threat({"id": "bad id with spaces"}) is None


def test_gib_refresh_fills_news_cves_and_campaigns(tmp_path):
    store.save_config(tmp_path, m(), {"sources": {k: k == "gib" for k in store.SOURCES}})
    seen = []
    routes = {GIB + "/sequence_list": json.dumps({"list": {"hi/open_threats": 100}}).encode(),
              GIB + "/apt/threat/updated": fix("gib-apt-threat.json"),
              GIB + "/hi/open_threats/updated": fix("gib-open-threats.json"),
              GIB + "/osi/vulnerability/updated": fix("gib-vulnerability.json")}   # hi/threat: not in this licence (404)
    res = feeds.Refresh(tmp_path, CONTENT, {"gib_user": "analyst@example.org", "gib": "gib-secret"},
                        fake_network(routes, seen), today=date(2026, 12, 17)).run()
    assert res["results"]["gib"]["ok"], res
    st = store.source_state(tmp_path, "gib")
    assert "cybercrime threat reports" in st["note"]
    assert st["cursors"]["hi/open_threats"] == 101 and st["cursors"]["apt"] == 303
    assert any("seqUpdate=100" in u for u, _ in seen if "/hi/open_threats/updated" in u)
    its = store.items(tmp_path)
    news = its["gib:ot-ot-0001"]
    assert news["kind"] == "news" and news["ioc_count"] >= 2
    assert any(t["id"].startswith("T1003") for t in news["techniques"])           # LSASS dumping in the text
    assert store.load_article(tmp_path, "gib:ot-ot-0001")["blocks"]
    camp = its["gib:apt-0007"]
    assert camp["kind"] == "campaign" and camp["url"].startswith("https://tap.group-ib.com/")
    assert {"T1566.001", "T1059.001"} <= {t["id"] for t in camp["techniques"]}
    cves = store.cves(tmp_path)
    assert cves["CVE-2026-99010"]["cvss"]["score"] == 9.8
    pr, reasons, _ = store.score(cves["CVE-2026-99010"], {})
    assert "Group-IB: exploited in the wild" in reasons
    for url, h in seen:
        assert url.startswith(GIB + "/")
    assert not any("gib-secret" in p.read_text() for p in (tmp_path / "intel").rglob("*.json"))


def test_gib_wrong_key_is_one_clear_error(tmp_path):
    import urllib.error
    store.save_config(tmp_path, m(), {"sources": {k: k == "gib" for k in store.SOURCES}})

    def opener(req):
        raise urllib.error.HTTPError(req.full_url, 401, "unauthorized", {}, io.BytesIO(b"{}"))
    res = feeds.Refresh(tmp_path, CONTENT, {"gib_user": "a@example.org", "gib": "bad"}, opener,
                        today=date(2026, 12, 17)).run()
    assert not res["results"]["gib"]["ok"] and "(401)" in res["results"]["gib"]["error"]
