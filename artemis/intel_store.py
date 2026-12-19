"""The Intel feed's offline store: what was pulled, what you read, your environment, and the priority of each item.

Everything lives in <data dir>/intel/ as plain JSON, so the feed works offline and can be carried to an air-gapped
machine (an intel pack, see pack_export / pack_import):

  config.json        sources turned on or off, the RSS feed list, retention, My environment (products, actors)
  state.json         per source: last refresh, outcome, ETag / Last-Modified, cursor (never an API key)
  cves.json          CVE records {CVE id: record} from the CVE List, NVD and CISA KEV
  kev.json           the CISA Known Exploited Vulnerabilities catalog {CVE id: entry}
  epss.csv.gz        the FIRST EPSS scores of every CVE, as published
  items.json         news articles and campaigns {id: item} (article text is kept apart)
  articles/<id>.json the readable text of an article (from the feed, or fetched from its page)
  attack_groups.json ATT&CK groups and their techniques, from the latest ATT&CK release
  read.json          items you opened {id: when}
  deployed.json      techniques your deployed detections cover (saved by the detection gap analysis)

API keys are never stored here: they come from environment variables or are kept for the session only.
"""
import csv
import gzip
import hashlib
import io
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

DIR = "intel"
FORMAT = "artemis-intel/1"
PACK_FORMAT = "artemis-intel-pack/1"
SOURCES = {
    "kev": {"label": "CISA KEV", "kind": "cve", "key": None,
            "about": "CVEs CISA knows are exploited in the wild, with a ransomware flag. No key."},
    "epss": {"label": "FIRST EPSS", "kind": "cve", "key": None,
             "about": "The chance that each CVE is exploited in the next 30 days. No key."},
    "cvelist": {"label": "CVE List", "kind": "cve", "key": None,
                "about": "Every new CVE, from the CVE Program's daily release on GitHub. No key."},
    "nvd": {"label": "NVD", "kind": "cve", "key": "optional",
            "about": "New CVEs with CVSS scores and affected products (CPE). A free key raises the rate limit."},
    "attack": {"label": "MITRE ATT&CK", "kind": "campaign", "key": None,
               "about": "ATT&CK campaigns and the latest techniques of each threat group. No key."},
    "rss": {"label": "News feeds (RSS)", "kind": "news", "key": None,
            "about": "Advisories and research from CERTs and vendor threat intel teams. No key."},
    "otx": {"label": "AlienVault OTX", "kind": "campaign", "key": "required",
            "about": "Pulses from the OTX community you subscribe to, with ATT&CK ids and IOCs. Free key."},
    "misp": {"label": "MISP", "kind": "campaign", "key": "required",
             "about": "Events from your own MISP instance, with ATT&CK tags and attributes. Your MISP key."},
    "gib": {"label": "Group-IB TI", "kind": "campaign", "key": "required",
            "about": "Group-IB threat reports (campaigns), open threats (News) and new vulnerabilities (CVEs). Group-IB licence."},
}
KINDS = ("cve", "campaign", "news")
KIND_LABELS = {"cve": "CVE", "campaign": "Campaign", "news": "News"}
DEFAULT_RETENTION = {"cve": 30, "news": 90, "campaign": 365}
MAX_PRODUCTS = 500
MAX_ACTORS = 200
MAX_FEEDS = 100
_FEED_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
_ITEM_ID = re.compile(r"^(CVE-\d{4}-\d{4,7}|[a-z]+:[A-Za-z0-9_.:-]{1,120})$")
_lock = threading.RLock()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def intel_dir(base: Path) -> Path:
    d = Path(base) / DIR
    d.mkdir(parents=True, exist_ok=True)
    return d


def _read(path: Path, default):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, type(default)) else default
    except Exception:
        return default


def _write(path: Path, data) -> None:
    _atomic_write(Path(path), json.dumps(data, ensure_ascii=False, separators=(",", ":")))


def item_hash(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", "replace")).hexdigest()[:16]


# ---------------------------------------------------------------------------------------------- config

_TAG = re.compile(r"[a-z][a-z0-9-]{1,40}$")


def default_feeds(intel_map: dict) -> list[dict]:
    return [{"id": f["id"], "name": f["name"], "url": f["url"], "enabled": True, "builtin": True}
            for f in intel_map.get("rss") or [] if f.get("id") and f.get("url")]


def load_config(base: Path, intel_map: dict) -> dict:
    raw = _read(intel_dir(base) / "config.json", {})
    sources = {k: bool((raw.get("sources") or {}).get(k, SOURCES[k]["key"] != "required")) for k in SOURCES}
    feeds = {f["id"]: f for f in default_feeds(intel_map)}
    for f in raw.get("rss") or []:
        if not isinstance(f, dict) or not _FEED_ID.match(str(f.get("id") or "")):
            continue
        if f["id"] in feeds:
            feeds[f["id"]]["enabled"] = bool(f.get("enabled", True))
        elif str(f.get("url") or "").startswith("https://"):
            feeds[f["id"]] = {"id": f["id"], "name": str(f.get("name") or f["id"])[:80], "url": f["url"][:500],
                              "enabled": bool(f.get("enabled", True)), "builtin": False}
    ret = dict(DEFAULT_RETENTION)
    for k, v in (raw.get("retention") or {}).items():
        if k in ret and isinstance(v, int) and 1 <= v <= 3650:
            ret[k] = v
    misp_url = raw.get("misp_url") if isinstance(raw.get("misp_url"), str) else ""
    return {"sources": sources, "rss": list(feeds.values())[:MAX_FEEDS], "retention": ret,
            "refresh_on_start": bool(raw.get("refresh_on_start", True)),
            "first_days": int(raw["first_days"]) if isinstance(raw.get("first_days"), int) and 1 <= raw["first_days"] <= 30 else 3,
            "products": [p for p in raw.get("products") or [] if isinstance(p, str)][:MAX_PRODUCTS],
            "watch_actors": [a for a in raw.get("watch_actors") or [] if isinstance(a, str)][:MAX_ACTORS],
            "sectors": [x for x in raw.get("sectors") or [] if isinstance(x, str) and _TAG.match(x)][:30],
            "countries": [x for x in raw.get("countries") or [] if isinstance(x, str) and re.fullmatch(r"[A-Z]{2}", x)][:80],
            "regions": [x for x in raw.get("regions") or [] if isinstance(x, str) and _TAG.match(x)][:20],
            "misp_url": misp_url[:300], "gib_url": (raw.get("gib_url") or "")[:300] if isinstance(raw.get("gib_url"), str) else ""}


def save_config(base: Path, intel_map: dict, changes: dict) -> dict:
    """Merge validated `changes` into config.json and return the whole config."""
    if not isinstance(changes, dict):
        raise ValueError("settings must be a mapping")
    with _lock:
        cfg = load_config(base, intel_map)
        if "sources" in changes:
            for k, v in (changes["sources"] or {}).items():
                if k not in SOURCES:
                    raise ValueError(f"unknown source {k!r}")
                cfg["sources"][k] = bool(v)
        if "rss" in changes:
            feeds = []
            seen = set()
            for f in changes["rss"] or []:
                if not isinstance(f, dict):
                    raise ValueError("a feed must be a mapping")
                url = str(f.get("url") or "").strip()
                name = re.sub(r"\s+", " ", str(f.get("name") or "")).strip()[:80]
                if not re.match(r"^https://[^\s\"'<>]+$", url):
                    raise ValueError(f"feed address must start with https:// ({url[:60] or 'empty'})")
                fid = str(f.get("id") or "").strip() or ("my-" + item_hash(url)[:10])
                if not _FEED_ID.match(fid) or fid in seen:
                    raise ValueError(f"bad feed id {fid!r}")
                seen.add(fid)
                feeds.append({"id": fid, "name": name or url, "url": url, "enabled": bool(f.get("enabled", True))})
            if len(feeds) > MAX_FEEDS:
                raise ValueError(f"at most {MAX_FEEDS} feeds")
            cfg["rss"] = feeds
        if "retention" in changes:
            for k, v in (changes["retention"] or {}).items():
                if k not in DEFAULT_RETENTION or not isinstance(v, int) or not 1 <= v <= 3650:
                    raise ValueError("retention is a number of days from 1 to 3650")
                cfg["retention"][k] = v
        if "refresh_on_start" in changes:
            cfg["refresh_on_start"] = bool(changes["refresh_on_start"])
        if "first_days" in changes:
            v = changes["first_days"]
            if not isinstance(v, int) or not 1 <= v <= 30:
                raise ValueError("the first refresh looks back 1 to 30 days")
            cfg["first_days"] = v
        if "products" in changes:
            cfg["products"] = clean_lines(changes["products"], MAX_PRODUCTS)
        if "watch_actors" in changes:
            cfg["watch_actors"] = clean_lines(changes["watch_actors"], MAX_ACTORS)
        for k, pat, cap in (("sectors", _TAG, 30), ("regions", _TAG, 20), ("countries", re.compile(r"[A-Z]{2}$"), 80)):
            if k in changes:
                vals = changes[k] or []
                if not isinstance(vals, list) or not all(isinstance(v, str) and pat.match(v) for v in vals):
                    raise ValueError(f"{k} must be a list of ids")
                cfg[k] = list(dict.fromkeys(vals))[:cap]
        for k in ("misp_url", "gib_url"):
            if k in changes:
                v = str(changes[k] or "").strip().rstrip("/")
                if v and not v.startswith("https://"):
                    raise ValueError("the address must start with https://")
                cfg[k] = v[:300]
        stored = dict(cfg)
        stored["rss"] = [{k: f[k] for k in ("id", "name", "url", "enabled")} for f in cfg["rss"]]
        _write(intel_dir(base) / "config.json", stored)
        return load_config(base, intel_map)


def clean_lines(values, limit: int) -> list[str]:
    if isinstance(values, str):
        values = values.splitlines()
    out = []
    for v in values or []:
        if not isinstance(v, str):
            continue
        v = re.sub(r"\s+", " ", v).strip()[:120]
        if v and not v.startswith("#") and v.lower() not in {x.lower() for x in out}:
            out.append(v)
    return out[:limit]


def products_from_csv(text: str) -> list[str]:
    """Product lines from an asset inventory CSV: vendor and product columns when the header names them,
    else the first one or two columns."""
    rows = list(csv.reader(io.StringIO(text or "")))
    if not rows:
        return []
    head = [h.strip().lower() for h in rows[0]]
    vi = next((i for i, h in enumerate(head) if h in ("vendor", "manufacturer", "publisher", "vendorproject")), None)
    pi = next((i for i, h in enumerate(head) if h in ("product", "software", "application", "name", "title")), None)
    body = rows[1:] if (vi is not None or pi is not None) else rows
    out = []
    for r in body:
        if vi is not None or pi is not None:
            parts = [r[i].strip() for i in (vi, pi) if i is not None and i < len(r) and r[i].strip()]
        else:
            parts = [c.strip() for c in r[:2] if c.strip()]
        if parts:
            line = " ".join(parts)
            if line.lower() not in {x.lower() for x in out}:
                out.append(line)
    return out[:MAX_PRODUCTS]


# ---------------------------------------------------------------------------------------------- state

def load_state(base: Path) -> dict:
    st = _read(intel_dir(base) / "state.json", {})
    st.setdefault("sources", {})
    return st


def save_state(base: Path, st: dict) -> None:
    with _lock:
        _write(intel_dir(base) / "state.json", st)


def source_state(base: Path, sid: str) -> dict:
    return dict(load_state(base)["sources"].get(sid) or {})


def set_source_state(base: Path, sid: str, **kw) -> None:
    with _lock:
        st = load_state(base)
        cur = st["sources"].setdefault(sid, {})
        cur.update({k: v for k, v in kw.items() if v is not None})
        st["sources"][sid] = cur
        save_state(base, st)


def visit(base: Path) -> str:
    """Record a visit to the Intel tab; returns the time of the previous one ("" the first time)."""
    with _lock:
        st = load_state(base)
        prev = st.get("last_visit") or ""
        st["last_visit"] = now_iso()
        save_state(base, st)
        return prev


def read_map(base: Path) -> dict:
    return _read(intel_dir(base) / "read.json", {})


def mark_read(base: Path, ids: list, read: bool = True) -> int:
    with _lock:
        r = read_map(base)
        n = 0
        for i in ids or []:
            if not isinstance(i, str) or not _ITEM_ID.match(i):
                continue
            if read and i not in r:
                r[i] = now_iso()
                n += 1
            elif not read and i in r:
                del r[i]
                n += 1
        if len(r) > 100_000:
            r = dict(sorted(r.items(), key=lambda kv: kv[1])[-100_000:])
        _write(intel_dir(base) / "read.json", r)
        return n


# ---------------------------------------------------------------------------------------------- data files

class _Cache:
    def __init__(self):
        self.files: dict[str, tuple[float, object]] = {}

    def get(self, path: Path, loader):
        try:
            mt = path.stat().st_mtime_ns
        except OSError:
            self.files.pop(str(path), None)
            return loader(None)
        hit = self.files.get(str(path))
        if hit and hit[0] == mt:
            return hit[1]
        val = loader(path)
        self.files[str(path)] = (mt, val)
        return val


_cache = _Cache()


def cves(base: Path) -> dict:
    return _cache.get(intel_dir(base) / "cves.json", lambda p: _read(p, {}) if p else {})


def items(base: Path) -> dict:
    return _cache.get(intel_dir(base) / "items.json", lambda p: _read(p, {}) if p else {})


def kev(base: Path) -> dict:
    return _cache.get(intel_dir(base) / "kev.json", lambda p: _read(p, {}) if p else {})


def deployed(base: Path) -> set:
    return set(_cache.get(intel_dir(base) / "deployed.json",
                          lambda p: (_read(p, {}).get("techniques") or []) if p else []))


def save_deployed(base: Path, techniques, platform: str = "") -> None:
    _write(intel_dir(base) / "deployed.json", {"saved": now_iso(), "platform": platform,
                                               "techniques": sorted({t for t in techniques if isinstance(t, str)})})


def attack_groups(base: Path | None) -> dict:
    if base is None:
        return {}
    return _cache.get(Path(base) / DIR / "attack_groups.json", lambda p: _read(p, {}) if p else {})


def _load_epss(path):
    out = {}
    if path is None:
        return {"scores": out, "date": ""}
    date = ""
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("#"):
                    m = re.search(r"score_date:([0-9T:\-+Z.]+)", line)
                    if m:
                        date = m.group(1)[:10]
                    continue
                parts = line.strip().split(",")
                if len(parts) < 3 or not parts[0].startswith("CVE-"):
                    continue
                try:
                    out[parts[0]] = (float(parts[1]), float(parts[2]))
                except ValueError:
                    continue
    except Exception:
        return {"scores": {}, "date": ""}
    return {"scores": out, "date": date}


def epss(base: Path) -> dict:
    return _cache.get(intel_dir(base) / "epss.csv.gz", _load_epss)


def save_cves(base: Path, recs: dict) -> None:
    _write(intel_dir(base) / "cves.json", recs)


def save_items(base: Path, its: dict) -> None:
    _write(intel_dir(base) / "items.json", its)


def article_path(base: Path, item_id: str) -> Path:
    return intel_dir(base) / "articles" / (item_hash(item_id) + ".json")


def save_article(base: Path, item_id: str, blocks: list, links: list, fetched: bool) -> None:
    p = article_path(base, item_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    _write(p, {"id": item_id, "blocks": blocks, "links": links[:300], "fetched": bool(fetched), "saved": now_iso()})


def load_article(base: Path, item_id: str) -> dict | None:
    p = article_path(base, item_id)
    return _read(p, {}) or None if p.is_file() else None


def merge_cve(old: dict | None, new: dict) -> dict:
    """Merge two records of one CVE: keep what each source knows best (NVD's CVSS and CPEs, the CVE List's
    affected products and the earliest publication date)."""
    if not old:
        return dict(new)
    out = dict(old)
    for k, v in new.items():
        if v in (None, "", [], {}):
            continue
        if k == "sources":
            out[k] = sorted(set(old.get(k) or []) | set(v))
        elif k == "published":
            out[k] = min(x for x in (old.get(k), v) if x) if old.get(k) else v
        elif k in ("refs", "cpes", "cwes"):
            out[k] = list(dict.fromkeys(list(old.get(k) or []) + list(v)))[:30]
        elif k == "cvss" and old.get("cvss") and old["cvss"].get("source") == "nvd" and v.get("source") != "nvd":
            continue
        elif k == "title" and old.get("title_from") == "kev" and new.get("title_from") != "kev":
            continue
        else:
            out[k] = v
    return out


def prune(base: Path, retention: dict) -> dict:
    """Drop items older than their kind's retention. CVEs CISA added to KEV within the window stay."""
    now = datetime.now(timezone.utc)
    n = {"cve": 0, "news": 0, "campaign": 0}
    with _lock:
        recs = dict(cves(base))
        kv = kev(base)
        cut = now - timedelta(days=retention.get("cve", 30))
        for cid in list(recs):
            pub = parse_iso(recs[cid].get("published")) or now
            added = parse_iso((kv.get(cid) or {}).get("date_added")) if cid in kv else None
            if pub < cut and not (added and added >= cut):
                del recs[cid]
                n["cve"] += 1
        if n["cve"]:
            save_cves(base, recs)
        its = dict(items(base))
        for iid in list(its):
            k = its[iid].get("kind")
            if its[iid].get("source") == "attack":
                continue  # ATT&CK campaigns are reference data: kept until ATT&CK drops them
            when = parse_iso(its[iid].get("updated") or its[iid].get("published")) or now
            if when < now - timedelta(days=retention.get(k, 90)):
                del its[iid]
                n[k] = n.get(k, 0) + 1
                try:
                    article_path(base, iid).unlink()
                except OSError:
                    pass
        if n["news"] or n["campaign"]:
            save_items(base, its)
    return n


# ---------------------------------------------------------------------------------------------- priority

def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower().replace("_", " ")).strip()


def product_match(products: list[str], vendor_product: str, text: str = "") -> str | None:
    """The first product line whose words all appear in the item's vendor and product (or, for news, its text)."""
    hay = " " + _norm(vendor_product) + " "
    hay2 = " " + _norm(text) + " " if text else ""
    for p in products or []:
        words = _norm(p).split()
        if not words:
            continue
        if all(f" {w} " in hay for w in words) or (hay2 and all(f" {w} " in hay2 for w in words)):
            return p
    return None


def vendor_product(item: dict, kv_entry: dict | None = None) -> str:
    parts = [item.get("vendor") or "", item.get("product") or ""]
    parts += [" ".join(p) for p in item.get("products") or []]
    parts += [" ".join(c.split(":")[3:5]) for c in item.get("cpes") or [] if c.count(":") >= 4]
    if kv_entry:
        parts += [kv_entry.get("vendor") or "", kv_entry.get("product") or ""]
    return " ".join(parts)


def score(item: dict, ctx: dict) -> tuple[int, list[str], bool]:
    """(priority 0-100, reasons, relevant to My environment) for one item. ctx: kev, epss, products, watch,
    deployed, huntable, cve_rules, platform, now."""
    reasons, s, relevant = [], 0, False
    now = ctx.get("now") or datetime.now(timezone.utc)
    kv = ctx.get("kev") or {}
    techs = [t["id"] for t in item.get("techniques") or []]
    if item["kind"] == "cve":
        cid = item["id"]
        k = kv.get(cid)
        if k:
            s += 35
            reasons.append(f"CISA KEV since {k.get('date_added')}: exploited in the wild")
            if str(k.get("ransomware") or "").lower() == "known":
                s += 10
                reasons.append("Used in ransomware campaigns")
        elif item.get("gib_in_wild"):
            s += 25
            reasons.append("Group-IB: exploited in the wild")
        if item.get("gib_exploit") and not k:
            s += 8
            reasons.append("Group-IB: a public exploit exists")
        e = (ctx.get("epss") or {}).get(cid)
        if e:
            s += round(25 * e[0])
            if e[0] >= 0.01:
                reasons.append(f"EPSS {e[0] * 100:.1f}%: more likely to be exploited than {e[1] * 100:.0f}% of CVEs")
        cv = (item.get("cvss") or {}).get("score")
        if isinstance(cv, (int, float)):
            s += 10 if cv >= 9 else 6 if cv >= 7 else 2 if cv >= 4 else 0
            if cv >= 7:
                reasons.append(f"CVSS {cv:g} ({(item.get('cvss') or {}).get('severity') or ''})".replace(" ()", ""))
        hit = product_match(ctx.get("products"), vendor_product(item, k))
        if hit:
            s += 25
            relevant = True
            reasons.insert(0, f"Matches “{hit}” in My environment")
        elif ctx.get("products") and (item.get("vendor") or item.get("product") or k):
            s -= 10
        if cid in (ctx.get("cve_rules") or ()):
            s += 8
            reasons.append("A Sigma rule exists for this CVE")
    else:
        s += 10
        if techs:
            s += min(15, 3 * len(techs))
        cv_kev = [c for c in item.get("cves") or [] if c in kv]
        if cv_kev:
            s += 20
            reasons.append("Mentions " + ", ".join(cv_kev[:3]) + (" (in CISA KEV)" if len(cv_kev) == 1 else " (all in CISA KEV)"))
        elif item.get("cves"):
            s += 5
        watch = {w.lower() for w in ctx.get("watch") or []}
        actors = item.get("actors") or []
        watched = [a["name"] for a in actors if a["name"].lower() in watch or a.get("matched", "").lower() in watch]
        watched += [n.strip() for n in (item.get("adversary") or "").split(",")
                    if n.strip().lower() in watch and n.strip() not in watched]
        if watched:
            s += 25
            relevant = True
            reasons.insert(0, "Names " + ", ".join(watched[:3]) + " from your watch list")
        elif actors:
            s += 8
            reasons.append("Names " + ", ".join(a["name"] for a in actors[:3]))
        tm = ctx.get("target_match")
        got = tm(item) if tm else {"sectors": [], "places": []}
        if got["sectors"]:
            s += 12
            relevant = True
            reasons.insert(0, "About your industry: " + ", ".join(got["sectors"][:2]))
        if got["places"]:
            s += 10
            relevant = True
            reasons.insert(0, "Mentions your region: " + ", ".join(got["places"][:3]))
        hit = product_match(ctx.get("products"), "", (item.get("title") or "") + " " + (item.get("summary") or ""))
        if hit:
            s += 20
            relevant = True
            reasons.insert(0, f"Mentions “{hit}” from My environment")
        if item.get("ioc_count"):
            s += 5
            reasons.append(f"{item['ioc_count']} indicators to sweep for")
    huntable = ctx.get("huntable")
    if huntable is not None and techs:
        h = [t for t in techs if t in huntable or t.split(".")[0] in huntable]
        if h:
            s += 4
            reasons.append(f"{len(h)} of {len(techs)} techniques have queries on {ctx.get('platform') or 'this platform'}")
    dep = ctx.get("deployed") or set()
    core = [t["id"] for t in item.get("techniques") or [] if t.get("how") not in ("follow-on", "actor")]
    if dep and core and all(t in dep or t.split(".")[0] in dep for t in core):
        s -= 8
        reasons.append("Your deployed detections already cover its techniques")
    pub = parse_iso(item.get("published"))
    if pub and now - pub <= timedelta(days=2):
        s += 5
    s = max(0, min(100, s))
    if s >= 60:
        relevant = True
    return s, reasons, relevant


# ---------------------------------------------------------------------------------------------- packs

def pack_export(base: Path) -> bytes:
    """Everything the feed holds (no state, no keys) as one gzip JSON file for an air-gapped machine."""
    d = intel_dir(base)
    arts = {}
    adir = d / "articles"
    if adir.is_dir():
        for f in adir.glob("*.json"):
            a = _read(f, {})
            if a.get("id"):
                arts[a["id"]] = a
    ep = b""
    if (d / "epss.csv.gz").is_file():
        ep = (d / "epss.csv.gz").read_bytes()
    doc = {"format": PACK_FORMAT, "exported": now_iso(), "cves": cves(base), "items": items(base), "kev": kev(base),
           "attack_groups": attack_groups(base), "articles": arts,
           "epss_gz_hex": ep.hex() if ep else ""}
    return gzip.compress(json.dumps(doc, ensure_ascii=False).encode("utf-8"))


def pack_import(base: Path, data: bytes) -> dict:
    """Merge an intel pack into the store. Returns counts."""
    try:
        raw = gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
        doc = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValueError("not an Artemis intel pack") from None
    if not isinstance(doc, dict) or doc.get("format") != PACK_FORMAT:
        raise ValueError("not an Artemis intel pack (format artemis-intel-pack/1)")
    with _lock:
        recs = dict(cves(base))
        n_c = 0
        for cid, r in (doc.get("cves") or {}).items():
            if isinstance(r, dict) and re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(cid)):
                recs[cid] = merge_cve(recs.get(cid), r)
                n_c += 1
        save_cves(base, recs)
        its = dict(items(base))
        n_i = 0
        for iid, it in (doc.get("items") or {}).items():
            if isinstance(it, dict) and _ITEM_ID.match(str(iid)) and it.get("kind") in KINDS:
                its[iid] = it
                n_i += 1
        save_items(base, its)
        kv = doc.get("kev")
        if isinstance(kv, dict) and kv:
            merged = dict(kev(base))
            merged.update({k: v for k, v in kv.items() if isinstance(v, dict)})
            _write(intel_dir(base) / "kev.json", merged)
        ag = doc.get("attack_groups")
        if isinstance(ag, dict) and ag.get("groups"):
            _write(intel_dir(base) / "attack_groups.json", ag)
        for iid, a in (doc.get("articles") or {}).items():
            if isinstance(a, dict) and isinstance(a.get("blocks"), list):
                save_article(base, iid, a["blocks"], a.get("links") or [], bool(a.get("fetched")))
        if doc.get("epss_gz_hex"):
            try:
                _atomic_write_bytes(intel_dir(base) / "epss.csv.gz", bytes.fromhex(doc["epss_gz_hex"]))
            except ValueError:
                pass
    return {"cves": n_c, "items": n_i, "kev": len(kv or {})}


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    from artemis.mysigma import _atomic_write_bytes as w
    w(Path(path), data)
