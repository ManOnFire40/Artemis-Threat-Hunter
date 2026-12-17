"""Pull the Intel feed: new CVEs, exploited vulnerabilities, campaigns and security news, read-only.

Sources (see intel_store.SOURCES for what each brings):
  kev      CISA KEV JSON (cisa.gov, with the cisagov/kev-data GitHub mirror as a fallback)
  epss     FIRST EPSS daily scores (CSV, gzip)
  cvelist  the CVE Program's daily delta release on GitHub (CVE JSON 5): every CVE published that day
  nvd      NVD CVE API 2.0 (an API key is optional; without one NVD allows 5 requests per 30 seconds)
  attack   MITRE ATT&CK Enterprise STIX on GitHub: campaigns and each group's techniques
  rss      RSS and Atom feeds (CERTs, vendor research)
  otx      AlienVault OTX subscribed pulses (API key)
  misp     your MISP instance's events (URL and API key)
  gib      Group-IB TI threat reports (user name and API key; see gib.py)

Downloads are https only, size-capped, conditional (ETag / Last-Modified) where the server supports it, and never
send a key to another host after a redirect. Keys are passed in by the caller and never written anywhere.
Each source fails on its own: one unreachable feed does not stop the others.
"""
import gzip
import html
import io
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from artemis import intel_map as imap
from artemis import intel_targets as targets
from artemis import intel_store as store
from artemis import intel_text as itext
from artemis.ioc import parse_iocs
from artemis.sigma_sync import _SafeRedirect

KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CVELIST_URL = ("https://github.com/CVEProject/cvelistV5/releases/download/cve_{d}_at_end_of_day/"
               "{d}_delta_CVEs_at_end_of_day.zip")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OTX_URL = "https://otx.alienvault.com/api/v1"
UA = "Artemis-Threat-Hunter"
# Article pages are read like a browser would (many news sites refuse unknown clients), still naming Artemis.
PAGE_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
           "Chrome/131.0 Safari/537.36 Artemis-Threat-Hunter")
_AUTH_HEADERS = ("authorization", "x-api-key", "x-otx-api-key", "apikey", "api-key", "x-goog-api-key")
TIMEOUT = 90
MAX_JSON = 250 * 1024 * 1024
MAX_FEED = 15 * 1024 * 1024
MAX_PAGE = 8 * 1024 * 1024
MAX_PER_FEED = 100
MAX_CVELIST_DAYS = 14
MAX_IOC_LINES = 2000


class FeedError(Exception):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


class Resp:
    def __init__(self, status, body=b"", etag="", last_modified="", url=""):
        self.status, self.body, self.etag, self.last_modified, self.url = status, body, etag, last_modified, url


class Fetcher:
    """https GET with size cap, conditional requests and safe redirects. `opener(req)` can be injected (tests)."""

    def __init__(self, opener=None, sleep=time.sleep):
        self._opener = opener
        self.sleep = sleep
        if opener is None:
            self._op = urllib.request.build_opener(_SafeRedirect, urllib.request.HTTPSHandler(
                context=ssl.create_default_context()))

    def get(self, url: str, headers: dict | None = None, etag: str = "", last_modified: str = "",
            max_bytes: int = MAX_JSON, method: str = "GET", body: bytes | None = None) -> Resp:
        if not url.lower().startswith("https://"):
            raise FeedError("only https addresses are allowed")
        h = {"User-Agent": UA, "Accept": "*/*"}
        h.update(headers or {})
        if etag:
            h["If-None-Match"] = etag
        if last_modified:
            h["If-Modified-Since"] = last_modified
        req = urllib.request.Request(url, headers=h, method=method, data=body)
        host = urllib.parse.urlsplit(url).netloc
        try:
            resp = self._opener(req) if self._opener else self._op.open(req, timeout=TIMEOUT)
            with resp:
                data = resp.read(max_bytes + 1)
                hdrs = getattr(resp, "headers", {}) or {}
                status = getattr(resp, "status", None) or getattr(resp, "code", 200)
                final = getattr(resp, "url", url) or url
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return Resp(304, b"", etag, last_modified, url)
            if e.code in (401, 403):
                if any(k.lower() in _AUTH_HEADERS for k in h):
                    raise FeedError(f"{host} refused the request ({e.code}): check the API key, or a proxy blocks it",
                                    e.code) from None
                raise FeedError(f"{host} refused the request ({e.code}): the site blocks automatic readers, "
                                "or a proxy blocks it", e.code) from None
            if e.code == 404:
                raise FeedError(f"not found on {host} (404)", 404) from None
            if e.code == 429:
                raise FeedError(f"{host} asks to slow down (429): try again later", 429) from None
            raise FeedError(f"{host} answered HTTP {e.code}", e.code) from None
        except urllib.error.URLError as e:
            raise FeedError(f"could not reach {host} ({e.reason})") from None
        except TimeoutError:
            raise FeedError(f"{host} did not answer in time") from None
        except OSError as e:
            raise FeedError(f"connection to {host} failed ({e.strerror or type(e).__name__})") from None
        if len(data) > max_bytes:
            raise FeedError(f"{host} sent more than {max_bytes // (1024 * 1024)} MB; refused")
        if str(final).lower().startswith("http://"):
            raise FeedError("the server redirected to http; refused")
        return Resp(int(status), data, (hdrs.get("ETag") or "") if hasattr(hdrs, "get") else "",
                    (hdrs.get("Last-Modified") or "") if hasattr(hdrs, "get") else "", final)


def _json(data: bytes):
    try:
        return json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        raise FeedError("the answer is not JSON") from None


# ---------------------------------------------------------------------------------------------- parsers

def parse_kev(doc: dict) -> dict:
    """{CVE id: entry} from the CISA KEV JSON."""
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise FeedError("not the CISA KEV catalog")
    out = {}
    for v in doc["vulnerabilities"]:
        cid = str(v.get("cveID") or "").strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cid):
            continue
        out[cid] = {"date_added": str(v.get("dateAdded") or "")[:10], "due": str(v.get("dueDate") or "")[:10],
                    "vendor": str(v.get("vendorProject") or "")[:120], "product": str(v.get("product") or "")[:120],
                    "name": str(v.get("vulnerabilityName") or "")[:300],
                    "description": str(v.get("shortDescription") or "")[:1200],
                    "action": str(v.get("requiredAction") or "")[:500],
                    "ransomware": str(v.get("knownRansomwareCampaignUse") or "Unknown")[:20],
                    "notes": str(v.get("notes") or "")[:1000],
                    "cwes": [str(c) for c in v.get("cwes") or [] if isinstance(c, str)][:10]}
    return out


def kev_record(cid: str, k: dict) -> dict:
    return {"id": cid, "kind": "cve", "title": k.get("name") or cid, "title_from": "kev",
            "summary": k.get("description") or "", "vendor": k.get("vendor") or "", "product": k.get("product") or "",
            "cwes": k.get("cwes") or [], "published": (k.get("date_added") or "") + "T00:00:00Z" if k.get("date_added") else "",
            "url": f"https://www.cve.org/CVERecord?id={cid}", "sources": ["kev"]}


def _cvss_from(metrics_list) -> dict | None:
    best = None
    for m in metrics_list or []:
        for key, ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")):
            d = m.get(key) if isinstance(m, dict) else None
            if isinstance(d, dict) and isinstance(d.get("baseScore"), (int, float)):
                cand = {"score": float(d["baseScore"]), "severity": str(d.get("baseSeverity") or "").title(),
                        "vector": str(d.get("vectorString") or "")[:200], "version": ver, "source": "cna"}
                if best is None or float(ver) > float(best["version"]):
                    best = cand
    return best


def parse_cve5(rec: dict) -> dict | None:
    """A compact record from a CVE JSON 5 record; None when it is rejected or unreadable."""
    meta = rec.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    cid = str(meta.get("cveId") or "").upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cid):
        return None
    cna = (rec.get("containers") or {}).get("cna") or {}
    desc = next((d.get("value") for d in cna.get("descriptions") or [] if str(d.get("lang", "")).startswith("en")), "")
    products, vendor, product = [], "", ""
    for a in cna.get("affected") or []:
        v, p = str(a.get("vendor") or "").replace("_", " ").strip(), str(a.get("product") or "").strip()
        if v.lower() in ("n/a", "unknown"):
            v = ""
        if p.lower() in ("n/a", "unknown"):
            p = ""
        if (v or p) and [v, p] not in products:
            products.append([v[:120], p[:120]])
    if products:
        vendor, product = products[0]
    cwes = []
    for pt in cna.get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            c = str(d.get("cweId") or "")
            if not c:
                m = re.search(r"CWE-\d+", str(d.get("description") or ""))
                c = m.group(0) if m else ""
            if c and c not in cwes:
                cwes.append(c)
    metrics = list(cna.get("metrics") or [])
    for adp in (rec.get("containers") or {}).get("adp") or []:
        metrics += adp.get("metrics") or []
    cvss = _cvss_from(metrics)
    title = str(cna.get("title") or "").strip()
    if not title:
        title = " ".join(x for x in (vendor, product) if x) or cid
    return {"id": cid, "kind": "cve", "title": title[:300], "summary": re.sub(r"\s+", " ", desc or "").strip()[:1500],
            "vendor": vendor, "product": product, "products": products[:10], "cwes": cwes[:10], "cvss": cvss,
            "published": itext.parse_date(meta.get("datePublished") or ""),
            "updated": itext.parse_date(meta.get("dateUpdated") or ""),
            "url": f"https://www.cve.org/CVERecord?id={cid}", "sources": ["cvelist"],
            "refs": [r.get("url") for r in cna.get("references") or []
                     if isinstance(r.get("url"), str) and r["url"].startswith("https://")][:15]}


def parse_cvelist_zip(data: bytes, keep) -> list[dict]:
    """Records from a CVE List delta zip, those `keep(record)` accepts."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise FeedError("the CVE List release is not a zip archive") from None
    out = []
    for info in zf.infolist():
        if info.is_dir() or not info.filename.endswith(".json") or info.file_size > 4 * 1024 * 1024:
            continue
        try:
            r = parse_cve5(json.loads(zf.read(info).decode("utf-8", errors="replace")))
        except Exception:
            continue
        if r and keep(r):
            out.append(r)
    return out


def parse_nvd(page: dict) -> list[dict]:
    out = []
    for v in page.get("vulnerabilities") or []:
        c = v.get("cve") or {}
        cid = str(c.get("id") or "").upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cid) or str(c.get("vulnStatus") or "").lower() == "rejected":
            continue
        desc = next((d.get("value") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        metrics = c.get("metrics") or {}
        cvss = None
        for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            for m in metrics.get(key) or []:
                d = m.get("cvssData") or {}
                if isinstance(d.get("baseScore"), (int, float)):
                    cvss = {"score": float(d["baseScore"]),
                            "severity": str(d.get("baseSeverity") or m.get("baseSeverity") or "").title(),
                            "vector": str(d.get("vectorString") or "")[:200], "version": ver, "source": "nvd"}
                    break
            if cvss:
                break
        cwes = []
        for w in c.get("weaknesses") or []:
            for d in w.get("description") or []:
                val = str(d.get("value") or "")
                if val.startswith("CWE-") and val not in cwes:
                    cwes.append(val)
        cpes = []
        for cfg in c.get("configurations") or []:
            for node in cfg.get("nodes") or []:
                for mt in node.get("cpeMatch") or []:
                    if mt.get("vulnerable") and isinstance(mt.get("criteria"), str) and mt["criteria"] not in cpes:
                        cpes.append(mt["criteria"])
        vendor = product = ""
        if cpes and cpes[0].count(":") >= 4:
            vendor, product = [x.replace("_", " ") for x in cpes[0].split(":")[3:5]]
        out.append({"id": cid, "kind": "cve", "title": " ".join(x for x in (vendor.title(), product) if x) or cid,
                    "summary": re.sub(r"\s+", " ", desc or "").strip()[:1500], "vendor": vendor, "product": product,
                    "cwes": cwes[:10], "cvss": cvss, "cpes": cpes[:30],
                    "published": itext.parse_date(c.get("published") or ""),
                    "updated": itext.parse_date(c.get("lastModified") or ""),
                    "url": f"https://nvd.nist.gov/vuln/detail/{cid}", "sources": ["nvd"],
                    "refs": [r.get("url") for r in c.get("references") or []
                             if isinstance(r.get("url"), str) and r["url"].startswith("https://")][:15]})
    return out


def _ext_id(o: dict) -> str:
    return next((r.get("external_id") for r in o.get("external_references") or []
                 if r.get("source_name") == "mitre-attack" and r.get("external_id")), "")


def parse_attack(doc: dict) -> tuple[list[dict], dict]:
    """(campaign items, {"source", "groups": [{id, name, aliases, techniques}]}) from ATT&CK STIX."""
    objs = doc.get("objects") if isinstance(doc, dict) else None
    if not isinstance(objs, list):
        raise FeedError("not ATT&CK STIX data")
    version = ""
    patterns, groups, camps, pnames = {}, {}, {}, {}
    for o in objs:
        t = o.get("type")
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        if t == "x-mitre-collection" and o.get("x_mitre_version"):
            version = str(o["x_mitre_version"])
        elif t == "attack-pattern":
            tid = _ext_id(o)
            if tid:
                patterns[o["id"]] = tid
                pnames[tid] = str(o.get("name") or tid)[:120]
        elif t == "intrusion-set":
            gid = _ext_id(o)
            if gid:
                groups[o["id"]] = {"id": gid, "name": o.get("name", gid),
                                   "aliases": [a for a in o.get("aliases") or [] if a != o.get("name")], "techniques": set()}
        elif t == "campaign":
            cid = _ext_id(o)
            if cid:
                camps[o["id"]] = {"o": o, "id": cid, "techniques": set(), "groups": []}
    for o in objs:
        if o.get("type") != "relationship" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        src, tgt, rt = o.get("source_ref"), o.get("target_ref"), o.get("relationship_type")
        if rt == "uses" and tgt in patterns:
            if src in groups:
                groups[src]["techniques"].add(patterns[tgt])
            elif src in camps:
                camps[src]["techniques"].add(patterns[tgt])
        elif rt == "attributed-to" and src in camps and tgt in groups:
            camps[src]["groups"].append(groups[tgt])
    items = []
    for c in camps.values():
        o = c["o"]
        desc = re.sub(r"\(Citation:[^)]*\)", "", str(o.get("description") or ""))
        desc = re.sub(r"\[([^\]]+)\]\(https?://[^)]+\)", r"\1", desc)
        desc = re.sub(r"\s+", " ", desc).strip()
        items.append({"id": f"attack:{c['id']}", "kind": "campaign", "source": "attack", "source_label": "MITRE ATT&CK",
                      "title": f"{o.get('name') or c['id']} ({c['id']})", "summary": desc[:2000],
                      "url": f"https://attack.mitre.org/campaigns/{c['id']}/",
                      "published": itext.parse_date(o.get("created") or ""),
                      "updated": itext.parse_date(o.get("modified") or ""),
                      "first_seen": str(o.get("first_seen") or "")[:10], "last_seen": str(o.get("last_seen") or "")[:10],
                      "listed": sorted(c["techniques"]),
                      "listed_actors": [{"id": g["id"], "name": g["name"]} for g in c["groups"]]})
    gl = [{"id": g["id"], "name": g["name"], "aliases": g["aliases"], "techniques": sorted(g["techniques"])}
          for g in groups.values() if g["techniques"]]
    return items, {"source": f"mitre-attack {version}".strip(), "fetched": store.now_iso(),
                   "groups": sorted(gl, key=lambda g: g["name"].lower()), "technique_names": pnames}


def rss_entries(feed: dict, parsed: dict, retention_days: int) -> list[tuple[dict, list, list]]:
    """(item, article blocks, links) per entry of a parsed feed, newest first, within the retention window."""
    cut = datetime.now(timezone.utc) - timedelta(days=retention_days)
    out = []
    for e in parsed.get("items") or []:
        link = e.get("link") or ""
        if not link.startswith("https://") and not link.startswith("http://"):
            link = ""
        key = e.get("guid") or link or e.get("title") or ""
        if not key:
            continue
        pub = e.get("published") or store.now_iso()
        d = store.parse_iso(pub)
        if d and d < cut:
            continue
        body_html = e.get("content_html") or e.get("summary_html") or ""
        blocks, links = itext.html_blocks(body_html, link if link.startswith("https://") else "")
        title = re.sub(r"\s+", " ", itext.plain(e.get("title") or "", 300)).strip() or "(untitled)"
        item = {"id": "news:" + store.item_hash(feed["id"] + "|" + key), "kind": "news", "source": "rss",
                "feed": feed["id"], "source_label": feed.get("name") or feed["id"], "title": title,
                "url": link if link.startswith("https://") else "", "published": pub,
                "author": (e.get("author") or "")[:120], "categories": e.get("categories") or [],
                "summary": itext.plain(e.get("summary_html") or body_html, 600),
                "text_len": sum(len(b["text"]) for b in blocks)}
        out.append((item, blocks, links))
    out.sort(key=lambda x: x[0]["published"], reverse=True)
    return out[:MAX_PER_FEED]


_OTX_IOC = {"FileHash-MD5", "FileHash-SHA1", "FileHash-SHA256", "IPv4", "IPv6", "domain", "hostname", "URL"}


def parse_otx(page: dict) -> list[dict]:
    out = []
    for p in page.get("results") or []:
        pid = str(p.get("id") or "")
        if not re.fullmatch(r"[A-Za-z0-9]{6,40}", pid):
            continue
        inds = [i for i in p.get("indicators") or [] if isinstance(i, dict)]
        iocs = [str(i.get("indicator")) for i in inds if i.get("type") in _OTX_IOC and i.get("indicator")]
        cves = [str(i.get("indicator")).upper() for i in inds if i.get("type") == "CVE"]
        listed = [str(a.get("id") if isinstance(a, dict) else a) for a in p.get("attack_ids") or []]
        out.append({"id": f"otx:{pid}", "kind": "campaign", "source": "otx", "source_label": "AlienVault OTX",
                    "title": str(p.get("name") or pid)[:300],
                    "summary": re.sub(r"\s+", " ", str(p.get("description") or "")).strip()[:2000],
                    "url": f"https://otx.alienvault.com/pulse/{pid}",
                    "published": itext.parse_date(p.get("created") or ""), "updated": itext.parse_date(p.get("modified") or ""),
                    "categories": [str(t) for t in p.get("tags") or []][:20],
                    "listed": [t for t in listed if imap.TECH_RE.fullmatch(t)],
                    "adversary": str(p.get("adversary") or "")[:120],
                    "malware": [str(m.get("display_name") if isinstance(m, dict) else m) for m in p.get("malware_families") or []][:20],
                    "cves_listed": cves[:50], "ioc_text": "\n".join(iocs[:MAX_IOC_LINES]),
                    "refs": [r for r in p.get("references") or [] if isinstance(r, str) and r.startswith("https://")][:15]})
    return out


_MISP_IOC = {"md5", "sha1", "sha256", "ip-dst", "ip-src", "ip-dst|port", "ip-src|port", "domain", "hostname", "url",
             "domain|ip", "filename|md5", "filename|sha1", "filename|sha256"}


def parse_misp(resp, base_url: str) -> list[dict]:
    rows = resp.get("response") if isinstance(resp, dict) else resp
    out = []
    for row in rows or []:
        ev = row.get("Event") if isinstance(row, dict) else None
        if not isinstance(ev, dict):
            continue
        uuid = str(ev.get("uuid") or "")
        if not re.fullmatch(r"[0-9a-fA-F-]{20,40}", uuid):
            continue
        tags = [str(t.get("name") or "") for t in ev.get("Tag") or [] if isinstance(t, dict)]
        for g in ev.get("Galaxy") or []:
            for c in g.get("GalaxyCluster") or []:
                tags.append(f"misp-galaxy:{g.get('type')}=\"{c.get('value')}\" {c.get('tag_name') or ''}")
        listed = []
        for t in tags:
            if "attack-pattern" in t or "mitre" in t:
                for tid in imap.TECH_RE.findall(t):
                    if tid not in listed:
                        listed.append(tid)
        actors = [m.group(1) for t in tags for m in [re.search(r'threat-actor="([^"]+)"', t)] if m]
        attrs = list(ev.get("Attribute") or [])
        for o in ev.get("Object") or []:
            attrs += o.get("Attribute") or []
        iocs, cves = [], []
        for a in attrs:
            ty, val = str(a.get("type") or ""), str(a.get("value") or "")
            if ty in _MISP_IOC and val:
                iocs.append(val.split("|")[-1] if "|" in ty else val)
            elif ty == "vulnerability" and val:
                cves.append(val.upper())
        ts = ev.get("publish_timestamp") or ev.get("timestamp")
        try:
            pub = itext.iso(datetime.fromtimestamp(int(ts), tz=timezone.utc)) if ts else itext.parse_date(ev.get("date") or "")
        except (TypeError, ValueError, OSError):
            pub = itext.parse_date(ev.get("date") or "")
        out.append({"id": f"misp:{uuid}", "kind": "campaign", "source": "misp", "source_label": "MISP",
                    "title": str(ev.get("info") or uuid)[:300], "summary": "",
                    "url": f"{base_url.rstrip('/')}/events/view/{ev.get('id')}" if ev.get("id") else "",
                    "published": pub, "categories": [t for t in tags if not t.startswith("misp-galaxy")][:20],
                    "listed": listed, "adversary": ", ".join(actors)[:200], "cves_listed": cves[:50],
                    "ioc_text": "\n".join(iocs[:MAX_IOC_LINES])})
    return out


GIB_COLLECTIONS = ("apt/threat", "hi/threat", "hi/open_threats", "osi/vulnerability")
GIB_COLLECTION_LABELS = {"apt/threat": "nation-state threat reports", "hi/threat": "cybercrime threat reports",
                         "hi/open_threats": "open threats (news)", "osi/vulnerability": "vulnerabilities"}
_GIB_ID = re.compile(r"[A-Za-z0-9_.:-]{1,120}")


def _gib_date(it: dict, keys) -> str:
    for k in keys:
        if it.get(k):
            d = itext.parse_date(str(it[k]))
            if d:
                return d
    return ""


def _gib_names(v) -> list[str]:
    from artemis import gib
    out = []
    for x in v if isinstance(v, list) else [v]:
        n = gib._txt(x.get("name") if isinstance(x, dict) else x)
        if n and n not in out:
            out.append(n)
    return out


def parse_gib_open_threat(it: dict) -> tuple[dict, list] | None:
    """A News item (and its article blocks) from one hi/open_threats record: a public report Group-IB collected."""
    from artemis import gib
    tid = str(it.get("id") or "")
    if not _GIB_ID.fullmatch(tid):
        return None
    data = it.get("data") if isinstance(it.get("data"), dict) else {}
    link = str(it.get("link") or "")
    link = link if link.startswith("https://") else ""
    body = gib._txt(it.get("text")) or gib._txt(it.get("original"))
    blocks, _ = itext.html_blocks(body if "<" in body else "".join(
        f"<p>{html.escape(p)}</p>" for p in re.split(r"\n\s*\n", body) if p.strip()), link)
    title = re.sub(r"\s+", " ", itext.plain(gib._txt(it.get("title")), 300)).strip() or "(untitled)"
    iocs = []
    for k in ("domains", "ip", "urls", "hashes"):
        for v in data.get(k) or []:
            v = gib._txt(v) if not isinstance(v, str) else v.strip()
            if v and len(iocs) < MAX_IOC_LINES:
                iocs.append(v)
    for f in data.get("files") or []:
        if isinstance(f, dict):
            hs = f.get("hashes") if isinstance(f.get("hashes"), dict) else f
            for h in ("sha256", "sha1", "md5"):
                v = hs.get(h)
                if isinstance(v, str) and v and len(iocs) < MAX_IOC_LINES:
                    iocs.append(v)
    actors = _gib_names(it.get("threatActors") or [])
    cves = [str(c.get("id") if isinstance(c, dict) else c).upper() for c in data.get("cve") or []]
    source = gib._txt(it.get("source"))
    item = {"id": f"gib:ot-{tid}", "kind": "news", "source": "gib", "feed": "gib",
            "source_label": "Group-IB TI" + (f" \u00b7 {source}" if source else ""), "title": title, "url": link,
            "published": _gib_date(it, ("dateDetected", "createdAt", "updatedAt")) or store.now_iso(),
            "author": "", "categories": ["Open threat"] + _gib_names(data.get("tags") or [])[:10],
            "summary": itext.plain(body, 600), "text_len": sum(len(b["text"]) for b in blocks),
            "adversary": ", ".join(actors)[:200], "malware": _gib_names(data.get("malware") or [])[:20],
            "cves_listed": [c for c in cves if re.fullmatch(r"CVE-\d{4}-\d{4,7}", c)][:50]}
    if iocs:
        item["ioc_text"] = "\n".join(iocs)
    return item, blocks


def parse_gib_vulnerability(it: dict) -> list[dict]:
    """CVE records from one osi/vulnerability record (an advisory that names one or more CVEs)."""
    from artemis import gib
    adv = str(it.get("id") or "")
    ids = [str(c).upper() for c in it.get("cveList") or [] if isinstance(c, str)]
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", adv.upper()):
        ids.insert(0, adv.upper())
    ids = [c for c in dict.fromkeys(ids) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", c)]
    if not ids:
        return []
    cv = it.get("cvss") if isinstance(it.get("cvss"), dict) else {}
    score = it.get("mergedCvss") if isinstance(it.get("mergedCvss"), (int, float)) else cv.get("score")
    cvss = None
    if isinstance(score, (int, float)) and 0 <= score <= 10:
        sev = "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score > 0 else "None"
        cvss = {"score": float(score), "severity": sev, "vector": str(it.get("mergedCvssVector") or cv.get("vector") or "")[:200],
                "version": "", "source": "gib"}
    products, vendors = [], []
    for c in it.get("cpeTable") or []:
        if isinstance(c, dict):
            v, p = str(c.get("vendor") or "").replace("_", " ").strip(), str(c.get("product") or "").replace("_", " ").strip()
            if p and len(products) < 10:
                pv = " ".join(x for x in (v.title(), p) if x)
                if pv not in products:
                    products.append(pv)
            if v and v not in vendors:
                vendors.append(v)
    desc = re.sub(r"\s+", " ", itext.plain(gib._txt(it.get("description")), 1500)).strip()
    title = re.sub(r"\s+", " ", gib._txt(it.get("title"))).strip()
    refs = [r for r in (it.get("references") or []) if isinstance(r, str) and r.startswith("https://")]
    href = str(it.get("href") or "")
    if href.startswith("https://"):
        refs.insert(0, href)
    flags = []
    if it.get("seenInTheWild"):
        flags.append("seen in the wild")
    if it.get("hasExploit"):
        n = it.get("exploitCount")
        flags.append(f"{n} public exploit{'s' if n != 1 else ''}" if isinstance(n, int) and n > 0 else "public exploit")
    out = []
    for cid in ids:
        rec = {"id": cid, "kind": "cve", "title": (title or cid)[:300],
               "summary": ((f"Group-IB: {', '.join(flags)}. " if flags else "") + desc)[:1500],
               "vendor": vendors[0].title() if vendors else "", "products": products,
               "published": _gib_date(it, ("datePublished", "dateModified")), "sources": ["gib"],
               "refs": refs[:15], "gib_exploit": bool(it.get("hasExploit")), "gib_in_wild": bool(it.get("seenInTheWild"))}
        if cvss:
            rec["cvss"] = cvss
        out.append(rec)
    return out


def parse_gib_threat(it: dict, kind: str) -> dict | None:
    from artemis import gib
    tid = str(it.get("id") or "")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", tid):
        return None
    title = gib._txt(it.get("title") or it.get("name") or (it.get("threatActor") or {}).get("name")) or tid
    pub = ""
    for k in ("datePublished", "createdAt", "dateFirstSeen", "updatedAt", "dateLastSeen"):
        if it.get(k):
            pub = itext.parse_date(str(it[k]))
            if pub:
                break
    blob = json.dumps(it)[:400_000]
    iocs = []

    def walk(o, key=""):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, k.lower())
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        elif isinstance(o, str) and key in ("md5", "sha1", "sha256", "ip", "domain", "url", "ipv4") and len(iocs) < MAX_IOC_LINES:
            iocs.append(o)
    walk(it.get("indicators") or it.get("indicatorsIds") or [])
    return {"id": f"gib:{tid}", "kind": "campaign", "source": "gib", "source_label": "Group-IB TI",
            "title": title[:300], "summary": gib._txt(it.get("shortDescription") or it.get("description"))[:2000],
            "url": f"https://tap.group-ib.com/ta/last-threats?threat={urllib.parse.quote(tid)}",
            "published": pub or store.now_iso(), "categories": [gib.KINDS.get(kind, kind)],
            "listed": gib._techniques(it), "adversary": ", ".join(n for _, n in gib._actor_refs(it))[:200],
            "cves_listed": imap.cves_in(blob)[:50], "ioc_text": "\n".join(iocs)}


# ---------------------------------------------------------------------------------------------- enrichment

def enrich(item: dict, m: dict, matcher, article_text: str = "") -> dict:
    """Add techniques, actors, CVEs and IOCs to a news or campaign item (CVE records use enrich_cve)."""
    text = " ".join([item.get("title") or "", item.get("summary") or "", " ".join(item.get("categories") or []),
                     item.get("adversary") or "", " ".join(item.get("malware") or []), article_text or ""])
    actors = []
    seen = set()
    for a in item.pop("listed_actors", None) or []:
        if a["id"] not in seen:
            seen.add(a["id"])
            actors.append({"id": a["id"], "name": a["name"], "matched": a["name"], "techniques": []})
    if matcher is not None:
        for a in matcher.find(text):
            if a["id"] not in seen:
                seen.add(a["id"])
                actors.append(a)
    listed = item.pop("listed", None) or []
    other = imap.text_techniques(m, text, None, listed)
    use_actor = [a for a in actors if a.get("techniques")] if len(other) < 3 else []
    item["techniques"] = imap.text_techniques(m, text, use_actor, listed)
    item["actors"] = [{"id": a["id"], "name": a["name"], "matched": a.get("matched") or a["name"]} for a in actors][:10]
    if m.get("_dir"):
        try:
            item["sectors"], item["countries"] = targets.find(m["_dir"], text, [a.get("targets") or "" for a in actors])
        except Exception:
            item["sectors"], item["countries"] = [], []
    item["cves"] = list(dict.fromkeys((item.pop("cves_listed", None) or []) + imap.cves_in(text)))[:50]
    ioc_text = item.pop("ioc_text", None)
    if ioc_text is None:
        ioc_text = imap.news_iocs(text)
    iocs = parse_iocs(ioc_text) if ioc_text else None
    n = iocs.count() if iocs else 0
    item["ioc_count"] = n
    item["iocs"] = "\n".join(v for k in iocs.values for v in iocs.values[k])[:200_000] if n else ""
    return item


def enrich_cve(rec: dict, m: dict) -> dict:
    techs, classes = imap.cve_techniques(m, rec)
    rec["techniques"] = techs
    rec["classes"] = classes
    return rec


# ---------------------------------------------------------------------------------------------- refresh

class Refresh:
    """One refresh of the enabled sources. progress(done, total, label) is called between steps."""

    def __init__(self, base: Path, content_dir: Path, keys: dict | None = None, opener=None, progress=None,
                 profiles: list | None = None, sleep=time.sleep, today: date | None = None):
        self.base = Path(base)
        self.m = imap.load_map(str(content_dir))
        self.cfg = store.load_config(self.base, self.m)
        self.keys = dict(keys or {})
        self.fetch = Fetcher(opener, sleep)
        self.progress = progress or (lambda *a: None)
        self.matcher = imap.ActorMatcher(profiles or [], self.m.get("alias_stoplist"))
        self.today = today or datetime.now(timezone.utc).date()
        self.results: dict[str, dict] = {}

    def steps(self, only=None) -> list[tuple[str, str]]:
        out = []
        for sid in ("kev", "epss", "cvelist", "nvd", "attack"):
            if self.cfg["sources"].get(sid) and (not only or sid in only):
                out.append((sid, store.SOURCES[sid]["label"]))
        if self.cfg["sources"].get("rss") and (not only or "rss" in only):
            for f in self.cfg["rss"]:
                if f.get("enabled"):
                    out.append(("rss:" + f["id"], f["name"]))
        for sid in ("otx", "misp", "gib"):
            if self.cfg["sources"].get(sid) and (not only or sid in only):
                out.append((sid, store.SOURCES[sid]["label"]))
        return out

    def run(self, only=None) -> dict:
        steps = self.steps(only)
        for i, (sid, label) in enumerate(steps):
            self.progress(i, len(steps), label)
            t0 = time.time()
            try:
                added = getattr(self, "_" + sid.split(":")[0])(sid)
                res = {"ok": True, "added": int(added or 0), "label": label}
            except Exception as exc:  # each source fails on its own
                res = {"ok": False, "error": str(exc)[:400], "label": label}
            res["seconds"] = round(time.time() - t0, 1)
            self.results[sid] = res
            state_id = sid if not sid.startswith("rss:") else sid
            store.set_source_state(self.base, state_id, fetched=store.now_iso(), ok=res["ok"],
                                   error=res.get("error", ""), added=res.get("added", 0))
        self.progress(len(steps), len(steps), "")
        pruned = store.prune(self.base, self.cfg["retention"])
        st = store.load_state(self.base)
        st["last_refresh"] = store.now_iso()
        store.save_state(self.base, st)
        return {"results": self.results, "pruned": pruned, "finished": st["last_refresh"]}

    # -- per source

    def _cond(self, sid):
        s = store.source_state(self.base, sid)
        return s.get("etag") or "", s.get("last_modified") or ""

    def _kev(self, sid):
        prev = store.source_state(self.base, sid)
        last_err, r = None, None
        for url in KEV_URLS:
            same = url == prev.get("url")
            try:
                r = self.fetch.get(url, etag=prev.get("etag", "") if same else "",
                                   last_modified=prev.get("last_modified", "") if same else "",
                                   max_bytes=50 * 1024 * 1024)
                break
            except FeedError as e:
                last_err = e
        if r is None:
            raise last_err or FeedError("CISA KEV could not be reached")
        if r.status == 304:
            return 0
        kv = parse_kev(_json(r.body))
        old = store.kev(self.base)
        new_ids = [c for c in kv if c not in old]
        store._write(store.intel_dir(self.base) / "kev.json", kv)
        cut = (datetime.now(timezone.utc) - timedelta(days=self.cfg["retention"]["cve"])).strftime("%Y-%m-%d")
        recs = dict(store.cves(self.base))
        added = 0
        for cid, k in kv.items():
            if k["date_added"] >= cut:
                if cid not in recs:
                    added += 1
                recs[cid] = enrich_cve(store.merge_cve(recs.get(cid), kev_record(cid, k)), self.m)
        store.save_cves(self.base, recs)
        store.set_source_state(self.base, sid, etag=r.etag, last_modified=r.last_modified, url=r.url, count=len(kv))
        return len(new_ids) if old else added

    def _epss(self, sid):
        etag, lm = self._cond(sid)
        r = self.fetch.get(EPSS_URL, etag=etag, last_modified=lm, max_bytes=80 * 1024 * 1024)
        if r.status == 304:
            return 0
        if r.body[:2] != b"\x1f\x8b":
            raise FeedError("the EPSS download is not a gzip file")
        try:
            head = gzip.decompress(r.body)[:200].decode("utf-8", "replace")
        except Exception:
            raise FeedError("the EPSS download is damaged") from None
        if "cve" not in head.lower():
            raise FeedError("the EPSS download has no CVE scores")
        store._atomic_write_bytes(store.intel_dir(self.base) / "epss.csv.gz", r.body)
        store.set_source_state(self.base, sid, etag=r.etag, last_modified=r.last_modified)
        return 0

    def _cvelist(self, sid):
        st = store.source_state(self.base, sid)
        yesterday = self.today - timedelta(days=1)
        try:
            start = date.fromisoformat(st["last_day"]) + timedelta(days=1)
        except Exception:
            start = self.today - timedelta(days=self.cfg["first_days"])
        start = max(start, yesterday - timedelta(days=MAX_CVELIST_DAYS - 1))
        recs = dict(store.cves(self.base))
        added, day, last_ok = 0, start, None
        while day <= yesterday:
            d = day.isoformat()
            try:
                r = self.fetch.get(CVELIST_URL.format(d=d), max_bytes=300 * 1024 * 1024)
            except FeedError as e:
                if "404" in str(e):
                    day += timedelta(days=1)  # that day's file is missing or not released yet
                    continue
                raise
            new_from = (day - timedelta(days=1)).isoformat()
            got = parse_cvelist_zip(r.body, lambda x: x["id"] in recs or (x.get("published") or "")[:10] >= new_from)
            for x in got:
                if x["id"] not in recs:
                    added += 1
                recs[x["id"]] = enrich_cve(store.merge_cve(recs.get(x["id"]), x), self.m)
            last_ok = d
            day += timedelta(days=1)
        store.save_cves(self.base, recs)
        if last_ok:
            store.set_source_state(self.base, sid, last_day=last_ok)
        return added

    def _nvd(self, sid):
        st = store.source_state(self.base, sid)
        now = datetime.now(timezone.utc)
        start = store.parse_iso(st.get("last") or "") or now - timedelta(days=self.cfg["first_days"])
        start = max(start - timedelta(hours=1), now - timedelta(days=119))
        key = (self.keys.get("nvd") or "").strip()
        headers = {"apiKey": key} if key else {}
        recs = dict(store.cves(self.base))
        added, idx, pages = 0, 0, 0
        fmt = "%Y-%m-%dT%H:%M:%S.000Z"
        while True:
            q = urllib.parse.urlencode({"pubStartDate": start.strftime(fmt), "pubEndDate": now.strftime(fmt),
                                        "resultsPerPage": 2000, "startIndex": idx})
            r = self.fetch.get(f"{NVD_URL}?{q}", headers=headers, max_bytes=200 * 1024 * 1024)
            page = _json(r.body)
            for x in parse_nvd(page):
                if x["id"] not in recs:
                    added += 1
                recs[x["id"]] = enrich_cve(store.merge_cve(recs.get(x["id"]), x), self.m)
            pages += 1
            total = int(page.get("totalResults") or 0)
            idx += int(page.get("resultsPerPage") or 0)
            if idx >= total or not page.get("resultsPerPage") or pages >= 20:
                break
            self.fetch.sleep(0.7 if key else 6.5)
        store.save_cves(self.base, recs)
        store.set_source_state(self.base, sid, last=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
        return added

    def _attack(self, sid):
        etag, lm = self._cond(sid)
        r = self.fetch.get(ATTACK_URL, etag=etag, last_modified=lm)
        if r.status == 304:
            return 0
        camps, groups = parse_attack(_json(r.body))
        store._write(store.intel_dir(self.base) / "attack_groups.json", groups)
        added = self._merge_items([enrich(c, self.m, None) for c in camps])
        store.set_source_state(self.base, sid, etag=r.etag, last_modified=r.last_modified, version=groups["source"])
        return added

    def _merge_items(self, new_items: list[dict]) -> int:
        its = dict(store.items(self.base))
        added = 0
        for it in new_items:
            if it["id"] not in its:
                added += 1
            its[it["id"]] = it
        store.save_items(self.base, its)
        return added

    def _rss(self, sid):
        fid = sid.split(":", 1)[1]
        feed = next((f for f in self.cfg["rss"] if f["id"] == fid), None)
        if feed is None:
            return 0
        etag, lm = self._cond(sid)
        r = self.fetch.get(feed["url"], etag=etag, last_modified=lm, max_bytes=MAX_FEED,
                           headers={"Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, */*"})
        if r.status == 304:
            return 0
        try:
            parsed = itext.parse_feed(r.body)
        except itext.FeedError as e:
            raise FeedError(str(e)) from None
        have = store.items(self.base)
        fresh = []
        for item, blocks, links in rss_entries(feed, parsed, self.cfg["retention"]["news"]):
            if item["id"] in have:
                continue
            store.save_article(self.base, item["id"], blocks, links, False)
            fresh.append(enrich(item, self.m, self.matcher, itext.blocks_text(blocks)))
        store.set_source_state(self.base, sid, etag=r.etag, last_modified=r.last_modified)
        return self._merge_items(fresh)

    def _otx(self, sid):
        key = (self.keys.get("otx") or "").strip()
        if not key:
            raise FeedError("enter an OTX API key (or set ARTEMIS_OTX_API_KEY)")
        from artemis.siem.http import Client
        c = Client(OTX_URL, {"X-OTX-API-KEY": key, "User-Agent": UA}, opener=self.fetch._opener)
        st = store.source_state(self.base, sid)
        since = st.get("last") or (datetime.now(timezone.utc) - timedelta(days=self.cfg["first_days"])).strftime("%Y-%m-%dT%H:%M:%S")
        got = []
        for page in range(1, 11):
            data = c.get_json("/pulses/subscribed", {"limit": 50, "page": page, "modified_since": since})
            got += parse_otx(data)
            if not data.get("next"):
                break
        added = self._merge_items([enrich(p, self.m, self.matcher) for p in got])
        store.set_source_state(self.base, sid, last=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"))
        return added

    def _misp(self, sid):
        url = (self.keys.get("misp_url") or self.cfg.get("misp_url") or "").strip()
        key = (self.keys.get("misp") or "").strip()
        if not url or not key:
            raise FeedError("enter the MISP address and API key (or set ARTEMIS_MISP_URL and ARTEMIS_MISP_KEY)")
        from artemis.siem.http import Client
        c = Client(url, {"Authorization": key, "User-Agent": UA}, verify=self.keys.get("misp_verify", True) is not False,
                   opener=self.fetch._opener)
        st = store.source_state(self.base, sid)
        days = self.cfg["first_days"] if not st.get("last") else max(
            1, (datetime.now(timezone.utc) - (store.parse_iso(st["last"]) or datetime.now(timezone.utc))).days + 1)
        got = []
        for page in range(1, 11):
            data = c.post_json("/events/restSearch", body={"returnFormat": "json", "published": True,
                                                           "publish_timestamp": f"{days}d", "limit": 50, "page": page,
                                                           "includeEventTags": True})
            rows = parse_misp(data, c.base)
            got += rows
            if len(rows) < 50:
                break
        added = self._merge_items([enrich(p, self.m, self.matcher) for p in got])
        store.set_source_state(self.base, sid, last=store.now_iso())
        return added

    def _gib(self, sid):
        """Group-IB TI: threat reports (campaigns), open threats (News) and new vulnerabilities (CVEs).

        Each collection is read from its own cursor; one the licence doesn't include (401/403/404) is skipped
        and named in the source's note, so the others still update."""
        from artemis import gib
        from artemis.siem.http import ConnectError
        user, key = (self.keys.get("gib_user") or "").strip(), (self.keys.get("gib") or "").strip()
        if not user or not key:
            raise FeedError("enter the Group-IB user name and API key (or set ARTEMIS_GIB_USER and ARTEMIS_GIB_API_KEY)")
        conn = gib.Connection(user, key, self.keys.get("gib_url") or self.cfg.get("gib_url") or gib.DEFAULT_URL,
                              opener=self.fetch._opener)
        st = store.source_state(self.base, sid)
        cursors = dict(st.get("cursors") or {})
        since = (self.today - timedelta(days=self.cfg["first_days"])).isoformat()
        items, cves, skipped, errors, done = [], [], [], [], 0
        have = store.items(self.base)
        for coll in GIB_COLLECTIONS:
            ck = coll.split("/")[0] if coll.endswith("/threat") else coll   # old cursors were "apt" and "hi"
            try:
                rows = self._gib_rows(conn, coll, cursors, ck, since)
            except (ConnectError, FeedError) as e:
                msg = str(e)
                if "(401)" in msg:
                    raise FeedError("Group-IB refused the user name or API key (401). Check both in the source settings") from None
                if re.search(r"\((403|404)\)", msg):
                    skipped.append(coll)
                else:
                    errors.append(f"{coll}: {msg[:160]}")
                continue
            done += 1
            for it in rows:
                if coll.endswith("/threat"):
                    x = parse_gib_threat(it, coll.split("/")[0])
                    if x:
                        items.append(enrich(x, self.m, self.matcher))
                elif coll == "hi/open_threats":
                    x = parse_gib_open_threat(it)
                    if x and x[0]["id"] not in have:
                        item, blocks = x
                        store.save_article(self.base, item["id"], blocks, [], item["text_len"] >= 1500)
                        items.append(enrich(item, self.m, self.matcher, itext.blocks_text(blocks)))
                else:
                    cves += parse_gib_vulnerability(it)
        if not done:
            raise FeedError("; ".join(errors) or "this Group-IB licence has none of the threat report, open threat or "
                            "vulnerability collections")
        added = self._merge_items(items)
        if cves:
            recs = dict(store.cves(self.base))
            for x in cves:
                if x["id"] not in recs:
                    added += 1
                recs[x["id"]] = enrich_cve(store.merge_cve(recs.get(x["id"]), x), self.m)
            store.save_cves(self.base, recs)
        note = ""
        if skipped:
            note = "Not in this licence: " + ", ".join(GIB_COLLECTION_LABELS[c] for c in skipped) + "."
        if errors:
            note = (note + " " if note else "") + "Failed: " + "; ".join(errors)
        store.set_source_state(self.base, sid, cursors=cursors, note=note[:400])
        return added

    def _gib_rows(self, conn, coll, cursors, ck, since):
        """New items of one collection since its cursor (the first run starts `first_days` ago)."""
        from artemis import gib
        seq = cursors.get(ck)
        if seq is None:
            try:
                data = conn.client.get_json("/sequence_list", {"date": since, "collection": coll})
                lst = data.get("list") if isinstance(data, dict) and isinstance(data.get("list"), dict) else data
                if isinstance(lst, dict) and isinstance(lst.get(coll), int):
                    seq = lst[coll]
            except Exception:
                seq = None   # read from the start of the feed instead (pages are capped below)
        rows = []
        for _ in range(10):
            params = {"limit": gib.PAGE}
            if seq is not None:
                params["seqUpdate"] = seq
            data = conn.client.get_json(f"/{coll}/updated", params)
            page = gib._items(data)
            rows += page
            nxt = data.get("seqUpdate") if isinstance(data, dict) else None
            if nxt is not None:
                cursors[ck] = nxt
            if not page or nxt is None or nxt == seq or len(page) < gib.PAGE:
                break
            seq = nxt
        return rows


# ---------------------------------------------------------------------------------------------- articles and offline import

def fetch_article(url: str, opener=None) -> tuple[list[dict], list[str], str]:
    """The readable text of an article page (for feeds that only carry a summary)."""
    host = urllib.parse.urlsplit(url).netloc
    try:
        r = Fetcher(opener).get(url, headers={
            "User-Agent": PAGE_UA, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9"}, max_bytes=MAX_PAGE)
    except FeedError as e:
        if e.status in (401, 403, 429, 503):
            why = {401: "requires a sign-in", 403: "blocks automated readers", 429: "is rate-limiting requests",
                   503: "is behind a bot check"}[e.status]
            raise FeedError(f"{host} {why} ({e.status}). Open it with View source to read it in your browser.",
                            e.status) from None
        raise
    html = r.body.decode("utf-8", errors="replace")
    return itext.article_blocks(html, r.url if str(r.url).startswith("https://") else url)


def import_file(base: Path, content_dir: Path, name: str, data: bytes, profiles: list | None = None) -> dict:
    """Read a saved feed file into the store (air-gapped use): the KEV JSON, the EPSS CSV(.gz), a CVE JSON 5 record
    or a CVE List delta zip, an NVD API answer, ATT&CK STIX, an RSS or Atom feed, an OTX pulse export, a MISP
    event export, or an Artemis intel pack."""
    m = imap.load_map(str(content_dir))
    cfg = store.load_config(base, m)
    low = name.lower()
    if data[:2] == b"\x1f\x8b":
        try:
            inner = gzip.decompress(data)
        except Exception:
            raise ValueError(f"{name}: the gzip file is damaged") from None
        if b'"artemis-intel-pack/1"' in inner[:4096]:
            return {"kind": "pack", **store.pack_import(base, data)}
        if b"cve" in inner[:300].lower() and b"epss" in inner[:300].lower():
            store._atomic_write_bytes(store.intel_dir(base) / "epss.csv.gz", data)
            return {"kind": "epss", "added": 0}
        data, low = inner, low[:-3] if low.endswith(".gz") else low
    head = data[:4096].lstrip()
    if head[:1] == b"{" and b'"artemis-intel-pack/1"' in head:
        return {"kind": "pack", **store.pack_import(base, data)}
    if low.endswith(".csv") and b"epss" in head[:300].lower():
        store._atomic_write_bytes(store.intel_dir(base) / "epss.csv.gz", gzip.compress(data))
        return {"kind": "epss", "added": 0}
    if low.endswith(".zip"):
        recs = dict(store.cves(base))
        got = parse_cvelist_zip(data, lambda x: True)
        for x in got:
            recs[x["id"]] = enrich_cve(store.merge_cve(recs.get(x["id"]), x), m)
        store.save_cves(base, recs)
        return {"kind": "cvelist", "added": len(got)}
    if head[:1] == b"<":
        parsed = itext.parse_feed(data)
        feed = {"id": "file-" + store.item_hash(name)[:8], "name": parsed.get("title") or Path(name).stem}
        r = Refresh.__new__(Refresh)
        r.base, r.m, r.cfg = Path(base), m, cfg
        r.matcher = imap.ActorMatcher(profiles or [], m.get("alias_stoplist"))
        fresh = []
        for item, blocks, links in rss_entries(feed, parsed, 3650):
            store.save_article(base, item["id"], blocks, links, False)
            fresh.append(enrich(item, m, r.matcher, itext.blocks_text(blocks)))
        return {"kind": "rss", "added": r._merge_items(fresh)}
    doc = _json(data)
    matcher = imap.ActorMatcher(profiles or [], m.get("alias_stoplist"))
    r = Refresh.__new__(Refresh)
    r.base, r.m, r.cfg = Path(base), m, cfg
    if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list) and doc.get("catalogVersion"):
        kv = parse_kev(doc)
        store._write(store.intel_dir(base) / "kev.json", kv)
        cut = (datetime.now(timezone.utc) - timedelta(days=cfg["retention"]["cve"])).strftime("%Y-%m-%d")
        recs = dict(store.cves(base))
        n = 0
        for cid, k in kv.items():
            if k["date_added"] >= cut:
                recs[cid] = enrich_cve(store.merge_cve(recs.get(cid), kev_record(cid, k)), m)
                n += 1
        store.save_cves(base, recs)
        return {"kind": "kev", "added": n, "catalog": len(kv)}
    if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list):
        recs = dict(store.cves(base))
        got = parse_nvd(doc)
        for x in got:
            recs[x["id"]] = enrich_cve(store.merge_cve(recs.get(x["id"]), x), m)
        store.save_cves(base, recs)
        return {"kind": "nvd", "added": len(got)}
    if isinstance(doc, dict) and doc.get("cveMetadata"):
        x = parse_cve5(doc)
        if not x:
            raise ValueError("the CVE record is not published")
        recs = dict(store.cves(base))
        recs[x["id"]] = enrich_cve(store.merge_cve(recs.get(x["id"]), x), m)
        store.save_cves(base, recs)
        return {"kind": "cve", "added": 1}
    if isinstance(doc, dict) and isinstance(doc.get("objects"), list):
        camps, groups = parse_attack(doc)
        store._write(store.intel_dir(base) / "attack_groups.json", groups)
        return {"kind": "attack", "added": r._merge_items([enrich(c, m, None) for c in camps])}
    if isinstance(doc, dict) and isinstance(doc.get("results"), list):
        return {"kind": "otx", "added": r._merge_items([enrich(p, m, matcher) for p in parse_otx(doc)])}
    if isinstance(doc, dict) and doc.get("id") and doc.get("indicators") is not None and doc.get("name"):
        return {"kind": "otx", "added": r._merge_items([enrich(p, m, matcher) for p in parse_otx({"results": [doc]})])}
    if isinstance(doc, (dict, list)) and ('"Event"' in data[:200_000].decode("utf-8", "replace")):
        rows = doc if isinstance(doc, list) else (doc.get("response") if isinstance(doc.get("response"), list) else [doc])
        return {"kind": "misp", "added": r._merge_items([enrich(p, m, matcher) for p in parse_misp({"response": rows}, cfg.get("misp_url") or "")])}
    raise ValueError(f"{name}: not a feed Artemis can read (KEV, EPSS, CVE, NVD, ATT&CK, RSS/Atom, OTX, MISP or an intel pack)")
