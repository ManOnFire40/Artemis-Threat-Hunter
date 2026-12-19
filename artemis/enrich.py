"""Optional IOC enrichment: VirusTotal, AbuseIPDB and Shodan lookups for the indicators on the IOCs tab.

Nothing is looked up until the analyst adds a key for a service and clicks Enrich: only the indicator values are
sent, to the services whose keys are set. Keys stay in memory for the session, or come from ARTEMIS_VT_API_KEY,
ARTEMIS_ABUSEIPDB_API_KEY and ARTEMIS_SHODAN_API_KEY; they are never written to disk or returned to the page.
Answers are cached for 24 hours in <data>/enrich-cache.json so the free-tier quotas last.

APIs (public documentation): VirusTotal v3 GET /api/v3/{files|ip_addresses|domains|urls}/{id} with x-apikey;
AbuseIPDB v2 GET /api/v2/check?ipAddress=&maxAgeInDays=90 with Key; Shodan GET /shodan/host/{ip}?key=.
"""
import base64
import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from artemis.myhunts import _atomic_write

CACHE = "enrich-cache.json"
CACHE_SECONDS = 24 * 3600
MAX_PER_RUN = 25
TIMEOUT = 20
PROVIDERS = {
    "virustotal": {"label": "VirusTotal", "env": "ARTEMIS_VT_API_KEY", "kinds": ("md5", "sha1", "sha256", "ip", "domain", "url"),
                   "free_limit": "4 lookups a minute, 500 a day (free API)", "pause": 15.5,
                   "site": "https://www.virustotal.com/gui/"},
    "abuseipdb": {"label": "AbuseIPDB", "env": "ARTEMIS_ABUSEIPDB_API_KEY", "kinds": ("ip",),
                  "free_limit": "1,000 checks a day (free plan)", "pause": 0.0, "site": "https://www.abuseipdb.com/check/"},
    "shodan": {"label": "Shodan", "env": "ARTEMIS_SHODAN_API_KEY", "kinds": ("ip",),
               "free_limit": "1 request a second; host lookups need a paid or membership key", "pause": 1.1,
               "site": "https://www.shodan.io/host/"},
}
VT_PATH = {"md5": "files", "sha1": "files", "sha256": "files", "ip": "ip_addresses", "domain": "domains", "url": "urls"}


class EnrichError(RuntimeError):
    pass


def _get(url: str, headers: dict, opener=None) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "ArtemisThreatHunter", **headers})
    try:
        if opener is not None:
            resp = opener(req, TIMEOUT)
        else:
            resp = urllib.request.urlopen(req, timeout=TIMEOUT)  # noqa: S310 (fixed https hosts)
        with resp:
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"_not_found": True}
        if e.code in (401, 403):
            raise EnrichError("the API key was refused") from None
        if e.code == 429:
            raise EnrichError("the service's rate limit was reached: wait a minute, or lower the number of indicators") from None
        raise EnrichError(f"HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise EnrichError(f"can't reach the service ({e.reason})") from None
    except ValueError:
        raise EnrichError("the answer was not JSON") from None


def _vt_id(kind: str, value: str) -> str:
    if kind == "url":
        return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").strip("=")
    return urllib.parse.quote(value, safe="")


def lookup_virustotal(kind: str, value: str, key: str, opener=None) -> dict:
    url = f"https://www.virustotal.com/api/v3/{VT_PATH[kind]}/{_vt_id(kind, value)}"
    data = _get(url, {"x-apikey": key}, opener)
    if data.get("_not_found"):
        return {"verdict": "unknown", "summary": "Not in VirusTotal", "link": _vt_link(kind, value)}
    a = (data.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    mal, sus = int(st.get("malicious") or 0), int(st.get("suspicious") or 0)
    total = sum(int(v or 0) for v in st.values()) if st else 0
    verdict = "malicious" if mal >= 3 else "suspicious" if mal or sus else "clean" if total else "unknown"
    facts = [f"{mal}/{total} engines flag it" if total else "no analysis yet"]
    if a.get("reputation") is not None:
        facts.append(f"reputation {a['reputation']}")
    if a.get("popular_threat_classification", {}).get("suggested_threat_label"):
        facts.append(a["popular_threat_classification"]["suggested_threat_label"])
    if a.get("meaningful_name"):
        facts.append(str(a["meaningful_name"])[:80])
    if a.get("as_owner"):
        facts.append(str(a["as_owner"])[:80])
    if a.get("country"):
        facts.append(str(a["country"]))
    return {"verdict": verdict, "summary": ", ".join(facts), "malicious": mal, "engines": total,
            "link": _vt_link(kind, value)}


def _vt_link(kind, value) -> str:
    if kind == "url":
        return "https://www.virustotal.com/gui/search/" + urllib.parse.quote(value, safe="")
    part = {"files": "file", "ip_addresses": "ip-address", "domains": "domain"}[VT_PATH[kind]]
    return f"https://www.virustotal.com/gui/{part}/{urllib.parse.quote(value, safe='')}"


def lookup_abuseipdb(kind: str, value: str, key: str, opener=None) -> dict:
    q = urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90})
    data = (_get(f"https://api.abuseipdb.com/api/v2/check?{q}", {"Key": key}, opener).get("data") or {})
    score = int(data.get("abuseConfidenceScore") or 0)
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
    facts = [f"abuse confidence {score}%", f"{int(data.get('totalReports') or 0)} report(s)"]
    for k in ("isp", "usageType", "countryCode"):
        if data.get(k):
            facts.append(str(data[k])[:60])
    if data.get("isTor"):
        facts.append("Tor exit node")
    return {"verdict": verdict, "summary": ", ".join(facts), "score": score,
            "link": PROVIDERS["abuseipdb"]["site"] + urllib.parse.quote(value)}


def lookup_shodan(kind: str, value: str, key: str, opener=None) -> dict:
    data = _get(f"https://api.shodan.io/shodan/host/{urllib.parse.quote(value)}?{urllib.parse.urlencode({'key': key})}",
                {}, opener)
    if data.get("_not_found"):
        return {"verdict": "unknown", "summary": "No open ports seen by Shodan", "link": PROVIDERS["shodan"]["site"] + value}
    ports = sorted({int(p) for p in data.get("ports") or [] if str(p).isdigit()})
    vulns = data.get("vulns") or []
    vulns = sorted(vulns.keys() if isinstance(vulns, dict) else vulns)
    facts = [("ports " + ", ".join(map(str, ports[:12])) + ("…" if len(ports) > 12 else "")) if ports else "no open ports"]
    if data.get("org"):
        facts.append(str(data["org"])[:60])
    if data.get("hostnames"):
        facts.append(", ".join(map(str, data["hostnames"][:3])))
    if vulns:
        facts.append(f"{len(vulns)} known CVE(s): " + ", ".join(vulns[:5]))
    if data.get("country_name"):
        facts.append(str(data["country_name"]))
    return {"verdict": "suspicious" if vulns else "info", "summary": "; ".join(facts), "ports": ports,
            "vulns": vulns[:50], "link": PROVIDERS["shodan"]["site"] + value}


LOOKUPS = {"virustotal": lookup_virustotal, "abuseipdb": lookup_abuseipdb, "shodan": lookup_shodan}


def _public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


def key_for(provider: str, session_keys: dict) -> str:
    return (session_keys or {}).get(provider) or os.environ.get(PROVIDERS[provider]["env"], "").strip()


def _load_cache(base) -> dict:
    if base is None:
        return {}
    try:
        data = json.loads((Path(base) / CACHE).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(base, cache: dict) -> None:
    if base is None:
        return
    now = time.time()
    keep = {k: v for k, v in cache.items() if now - v.get("at", 0) < CACHE_SECONDS}
    _atomic_write(Path(base) / CACHE, json.dumps(keep, ensure_ascii=False))


def enrich(indicators: list, session_keys: dict, base=None, opener=None, sleep=time.sleep,
           providers: list | None = None, max_items: int = MAX_PER_RUN, progress=None) -> dict:
    """Look up [{"kind", "value"}] with every provider that has a key and handles that kind. Private and
    reserved IP addresses are never sent. Returns {"results": [{kind, value, verdict, lookups: {provider: …}}],
    "skipped": n, "providers": [ids used]}."""
    use = [p for p in (providers or PROVIDERS) if p in PROVIDERS and key_for(p, session_keys)]
    if not use:
        raise EnrichError("add an API key for VirusTotal, AbuseIPDB or Shodan first")
    cache = _load_cache(base)
    out, skipped, last_call = [], 0, {}
    seen = set()
    todo = []
    for ind in indicators or []:
        kind, value = ind.get("kind"), str(ind.get("value") or "").strip()
        if not value or (kind, value) in seen:
            continue
        seen.add((kind, value))
        if not any(kind in PROVIDERS[p]["kinds"] for p in use):
            continue
        if kind == "ip" and not _public_ip(value):
            out.append({"kind": kind, "value": value, "verdict": "private", "lookups": {},
                        "note": "private or reserved address: not sent"})
            continue
        todo.append((kind, value))
    if len(todo) > max_items:
        skipped = len(todo) - max_items
        todo = todo[:max_items]
    for n, (kind, value) in enumerate(todo):
        row = {"kind": kind, "value": value, "lookups": {}}
        for p in use:
            if kind not in PROVIDERS[p]["kinds"]:
                continue
            ck = f"{p}|{kind}|{value}"
            hit = cache.get(ck)
            if hit and time.time() - hit.get("at", 0) < CACHE_SECONDS:
                row["lookups"][p] = {**hit["result"], "cached": True}
                continue
            wait = PROVIDERS[p]["pause"] - (time.monotonic() - last_call.get(p, -1e9))
            if wait > 0:
                sleep(wait)
            try:
                res = LOOKUPS[p](kind, value, key_for(p, session_keys), opener)
                cache[ck] = {"at": time.time(), "result": res}
            except EnrichError as e:
                res = {"verdict": "error", "summary": str(e)}
            last_call[p] = time.monotonic()
            row["lookups"][p] = res
        row["verdict"] = _overall([v.get("verdict") for v in row["lookups"].values()])
        out.append(row)
        if progress:
            progress(n + 1, len(todo))
    _save_cache(base, cache)
    order = {"malicious": 0, "suspicious": 1, "error": 2, "info": 3, "unknown": 4, "clean": 5, "private": 6}
    out.sort(key=lambda r: order.get(r.get("verdict"), 9))
    return {"results": out, "skipped": skipped, "providers": use,
            "counts": {v: sum(1 for r in out if r.get("verdict") == v) for v in order}}


def _overall(verdicts: list) -> str:
    for v in ("malicious", "suspicious", "error", "info", "clean", "unknown"):
        if v in verdicts:
            return v
    return "unknown"


def info(session_keys: dict) -> dict:
    return {"providers": [{"id": pid, "label": p["label"], "env": p["env"], "kinds": list(p["kinds"]),
                           "free_limit": p["free_limit"],
                           "key": "session" if (session_keys or {}).get(pid) else
                           "environment" if os.environ.get(p["env"], "").strip() else ""}
                          for pid, p in PROVIDERS.items()], "max_per_run": MAX_PER_RUN}
