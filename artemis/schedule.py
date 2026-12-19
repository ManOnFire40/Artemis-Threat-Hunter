"""Scheduled hunts: saved hunt queries that run every night on a connected platform, and the morning summary.

A schedule is a hunt query for one platform plus a time of day (local time) and the days it runs. Artemis runs it
while the window is open (a due hunt also runs when Artemis starts after its time, once a day), or from a
scheduled task with `python -m artemis --run-scheduled` (connections from environment variables, see
`env_connection_options`). Every run is read-only: the same single search with a row cap as Run.

What is new: every row a hunt returns gets a fingerprint; a row whose fingerprint the hunt has not returned before
is new. The morning summary lists the runs since the analyst last marked the summary as read, new rows first.

Files in the data folder:
  schedules.json                       the schedules and each one's last result
  schedule-runs/<YYYY-MM-DD>/<id>.json one file per run (first 200 rows kept)
  schedule-runs/seen/<id>.json         the row fingerprints a hunt has returned (newest 20,000)
"""
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

FILE = "schedules.json"
RUNS = "schedule-runs"
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
WINDOWS = ("1h", "24h", "7d", "30d")
MAX_SCHEDULES = 200
KEEP_ROWS = 200
KEEP_SEEN = 20_000
KEEP_RUN_DAYS = 90
_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_ID = re.compile(r"^[a-z0-9]{6,32}$")
# Environment variables for headless runs: ARTEMIS_<PLATFORM>_URL / _TOKEN (+ _WORKSPACE, _PATTERN, _VERIFY).
ENV_PLATFORMS = ("splunk", "qradar", "elastic", "defender", "sentinel")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(stamp) -> datetime | None:
    try:
        return datetime.strptime(str(stamp), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def load(base) -> dict:
    """{"hunts": [...], "seen_until": iso | None}; an empty set when the file is missing or unreadable."""
    try:
        data = json.loads((Path(base) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    hunts = [h for h in data.get("hunts") or [] if isinstance(h, dict) and _ID.match(str(h.get("id", "")))]
    return {"hunts": hunts, "seen_until": data.get("seen_until")}


def _save(base, data: dict) -> None:
    _atomic_write(Path(base) / FILE, json.dumps({"version": 1, **data}, indent=1, ensure_ascii=False) + "\n")


def _clean(h: dict, known_targets=None) -> dict:
    if not isinstance(h, dict):
        raise ValueError("a schedule must be an object")
    title = str(h.get("title") or "").strip()
    if not title:
        raise ValueError("give the scheduled hunt a name")
    query = str(h.get("query") or "").strip()
    if not query:
        raise ValueError("the scheduled hunt has no query")
    if len(query) > 50_000:
        raise ValueError("the query is longer than 50,000 characters")
    target = str(h.get("target_id") or "")
    if known_targets is not None and target not in known_targets:
        raise ValueError("unknown platform")
    window = h.get("window") or "24h"
    if window not in WINDOWS:
        raise ValueError("pick a time window")
    at = str(h.get("time") or "02:00")
    if not _TIME.match(at):
        raise ValueError("the time must be HH:MM (24-hour)")
    days = [d for d in (h.get("days") or DAYS) if d in DAYS]
    if not days:
        raise ValueError("pick at least one day")
    try:
        limit = max(1, min(1000, int(h.get("limit") or 500)))
    except (TypeError, ValueError):
        limit = 500
    tid = str(h.get("technique_id") or "").strip().upper() or None
    return {"title": title[:200], "query": query, "target_id": target, "window": window, "time": at,
            "days": [d for d in DAYS if d in days], "limit": limit, "technique_id": tid,
            "enabled": h.get("enabled", True) is not False, "note": str(h.get("note") or "")[:500]}


def upsert(base, hunt: dict, known_targets=None) -> dict:
    """Add a schedule, or update the one with hunt["id"]. Returns the saved schedule."""
    data = load(base)
    clean = _clean(hunt, known_targets)
    hid = hunt.get("id")
    for h in data["hunts"]:
        if h["id"] == hid:
            h.update(clean)
            _save(base, data)
            return h
    if len(data["hunts"]) >= MAX_SCHEDULES:
        raise ValueError(f"you have {MAX_SCHEDULES} scheduled hunts already: delete one first")
    new = {"id": secrets.token_hex(6), **clean, "created": _iso(_now()), "last_run": None, "last_status": None,
           "last_count": None, "last_new": None, "last_error": None}
    data["hunts"].append(new)
    _save(base, data)
    return new


def delete(base, hid: str) -> None:
    data = load(base)
    before = len(data["hunts"])
    data["hunts"] = [h for h in data["hunts"] if h["id"] != hid]
    if len(data["hunts"]) == before:
        raise ValueError("no such scheduled hunt")
    _save(base, data)
    seen = Path(base) / RUNS / "seen" / f"{hid}.json"
    if seen.exists():
        seen.unlink()


def due(hunts: list, now_local: datetime) -> list:
    """Enabled schedules whose time today has passed, on one of their days, that have not run since then."""
    out = []
    day = DAYS[now_local.weekday()]
    for h in hunts:
        if not h.get("enabled", True) or day not in (h.get("days") or DAYS):
            continue
        hh, mm = (int(x) for x in h.get("time", "02:00").split(":"))
        slot = now_local.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if now_local < slot:
            continue
        last = _parse(h.get("last_run"))
        if last is not None and last.astimezone(slot.tzinfo) >= slot:
            continue
        out.append(h)
    return out


def next_run(h: dict, now_local: datetime) -> str | None:
    """The next local date and time the schedule will run, as 'YYYY-MM-DD HH:MM'."""
    if not h.get("enabled", True):
        return None
    hh, mm = (int(x) for x in h.get("time", "02:00").split(":"))
    for add in range(0, 8):
        d = now_local + timedelta(days=add)
        slot = d.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if DAYS[slot.weekday()] in (h.get("days") or DAYS) and (slot > now_local or h in due([h], now_local)):
            return slot.strftime("%Y-%m-%d %H:%M")
    return None


def _fingerprint(columns: list, row: list) -> str:
    """A row's identity: every column except the ones that change on each run (none today)."""
    return hashlib.sha1(json.dumps(row, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:20]


def _seen_path(base, hid) -> Path:
    return Path(base) / RUNS / "seen" / f"{hid}.json"


def run_one(base, hid: str, runner, now: datetime | None = None) -> dict:
    """Run one schedule with runner(target_id, query, window, limit) -> live run result (raises on failure),
    store the run and update the schedule. Returns the run record."""
    data = load(base)
    h = next((x for x in data["hunts"] if x["id"] == hid), None)
    if h is None:
        raise ValueError("no such scheduled hunt")
    started = now or _now()
    rec = {"hunt_id": hid, "title": h["title"], "target_id": h["target_id"], "technique_id": h.get("technique_id"),
           "query": h["query"], "window": h["window"], "started": _iso(started), "status": "ok", "error": None,
           "count": 0, "new": 0, "columns": [], "rows": [], "new_rows": [], "truncated": False}
    try:
        res = runner(h["target_id"], h["query"], h["window"], h.get("limit", 500))
        if not isinstance(res, dict) or res.get("error"):
            raise RuntimeError((res or {}).get("error") or "no answer")
        cols, rows = res.get("columns") or [], res.get("rows") or []
        seen_p = _seen_path(base, hid)
        try:
            seen = json.loads(seen_p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            seen = []
        known = set(seen)
        fresh_idx, fps = [], []
        for i, r in enumerate(rows):
            fp = _fingerprint(cols, r)
            fps.append(fp)
            if fp not in known:
                fresh_idx.append(i)
                known.add(fp)
                seen.append(fp)
        _atomic_write(seen_p, json.dumps(seen[-KEEP_SEEN:]))
        rec.update(columns=cols, rows=rows[:KEEP_ROWS], count=len(rows), new=len(fresh_idx),
                   new_rows=[i for i in fresh_idx if i < KEEP_ROWS], truncated=bool(res.get("truncated")),
                   platform=res.get("label"))
    except Exception as exc:  # the run is recorded either way, so the summary can say it failed
        rec.update(status="skipped" if getattr(exc, "skipped", False) else "error", error=str(exc)[:500])
    rec["finished"] = _iso(_now())
    day = started.astimezone().strftime("%Y-%m-%d")
    _atomic_write(Path(base) / RUNS / day / f"{hid}-{started.strftime('%H%M%S')}.json",
                  json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    data = load(base)  # re-read: the analyst may have edited schedules meanwhile
    for x in data["hunts"]:
        if x["id"] == hid:
            x.update(last_run=rec["started"], last_status=rec["status"], last_count=rec["count"],
                     last_new=rec["new"], last_error=rec["error"])
    _save(base, data)
    _prune(base)
    return rec


class Skipped(RuntimeError):
    skipped = True


def _prune(base) -> None:
    root = Path(base) / RUNS
    cutoff = (datetime.now() - timedelta(days=KEEP_RUN_DAYS)).strftime("%Y-%m-%d")
    for d in root.glob("20??-??-??"):
        if d.is_dir() and d.name < cutoff:
            for f in d.glob("*.json"):
                f.unlink()
            try:
                d.rmdir()
            except OSError:
                pass


def runs(base, since: datetime | None = None, limit: int = 500, after: bool = False) -> list:
    """Run records, newest first, started at or after `since` (strictly after it when `after`)."""
    root = Path(base) / RUNS
    out = []
    for d in sorted(root.glob("20??-??-??"), reverse=True):
        for f in sorted(d.glob("*.json"), reverse=True):
            try:
                rec = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            st = _parse(rec.get("started"))
            if since is not None and (st is None or st < since or (after and st <= since)):
                continue
            rec["file"] = f"{d.name}/{f.name}"
            out.append(rec)
        if len(out) >= limit:
            break
    out.sort(key=lambda r: r.get("started") or "", reverse=True)
    return out[:limit]


def get_run(base, ref: str) -> dict:
    if not re.fullmatch(r"20\d\d-\d\d-\d\d/[a-z0-9]+-\d{6}\.json", ref or ""):
        raise ValueError("unknown run")
    rec = json.loads((Path(base) / RUNS / ref).read_text(encoding="utf-8"))
    rec["file"] = ref
    return rec


def summary(base, since: datetime | None = None) -> dict:
    """The morning summary: runs since the summary was last marked read (else the last 24 hours)."""
    data = load(base)
    seen_until = _parse(data.get("seen_until"))
    start = since or seen_until or (_now() - timedelta(hours=24))
    recs = runs(base, start, after=since is None and seen_until is not None)
    latest = {}
    for r in recs:  # one line per hunt: its newest run, new rows added up over the period
        cur = latest.get(r["hunt_id"])
        if cur is None:
            latest[r["hunt_id"]] = {**{k: r[k] for k in ("hunt_id", "title", "target_id", "technique_id", "status",
                                                          "error", "count", "started", "file")},
                                    "new": r.get("new", 0), "runs": 1, "new_file": r["file"] if r.get("new") else None}
        else:
            cur["new"] += r.get("new", 0)
            cur["runs"] += 1
            if r.get("new") and not cur["new_file"]:
                cur["new_file"] = r["file"]
    lines = sorted(latest.values(), key=lambda x: (-(x["new"] > 0), x["status"] != "error", -x["new"], x["title"]))
    return {"since": _iso(start), "lines": lines, "runs": len(recs),
            "new_hits": sum(x["new"] for x in lines), "with_new": sum(1 for x in lines if x["new"]),
            "failed": sum(1 for x in lines if x["status"] == "error"), "schedules": len(data["hunts"]),
            "enabled": sum(1 for h in data["hunts"] if h.get("enabled", True))}


def mark_read(base) -> None:
    data = load(base)
    data["seen_until"] = _iso(_now())
    _save(base, data)


def markdown(s: dict, labels: dict | None = None) -> str:
    labels = labels or {}
    since = _parse(s["since"])
    lines = ["# Scheduled hunts: morning summary", "",
             f"Runs since {since.astimezone().strftime('%Y-%m-%d %H:%M') if since else s['since']}: {s['runs']}. "
             f"New hits: {s['new_hits']} in {s['with_new']} hunt(s). Failed: {s['failed']}.", ""]
    if not s["lines"]:
        lines.append("No scheduled hunt has run in this period.")
    else:
        lines += ["| Hunt | Platform | Last run | Rows | New | Status |", "|---|---|---|---|---|---|"]
        for x in s["lines"]:
            st = _parse(x["started"])
            lines.append(f"| {x['title']} | {labels.get(x['target_id'], x['target_id'])} | "
                         f"{st.astimezone().strftime('%Y-%m-%d %H:%M') if st else ''} | {x['count']} | {x['new']} | "
                         f"{'failed: ' + (x['error'] or '') if x['status'] == 'error' else x['status']} |")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- headless runs (Windows Task Scheduler, cron)

def env_connection_options(platform: str, environ=None) -> dict | None:
    """Connection options for a headless run from ARTEMIS_<PLATFORM>_URL / _TOKEN (and _WORKSPACE for
    Sentinel, _PATTERN for Elastic, _VERIFY=0 to skip TLS checks). None when the token is not set."""
    env = os.environ if environ is None else environ
    p = platform.upper()
    token = env.get(f"ARTEMIS_{p}_TOKEN", "").strip()
    if not token:
        return None
    opts = {"token": token, "url": env.get(f"ARTEMIS_{p}_URL", "").strip()}
    if env.get(f"ARTEMIS_{p}_WORKSPACE"):
        opts["workspace"] = env[f"ARTEMIS_{p}_WORKSPACE"].strip()
    if env.get(f"ARTEMIS_{p}_PATTERN"):
        opts["pattern"] = env[f"ARTEMIS_{p}_PATTERN"].strip()
    if env.get(f"ARTEMIS_{p}_VERIFY", "1").strip() in ("0", "false", "no"):
        opts["verify"] = False
    return opts


def task_command(python_exe: str, script: str | None = None, at: str = "02:00") -> dict:
    """The commands that register a daily scheduled task (Windows) and a cron line (Linux/macOS). Shown to
    copy; Artemis never registers them itself."""
    run = f'"{python_exe}" -m artemis --run-scheduled' if not script else f'"{script}" --run-scheduled'
    hh, mm = at.split(":")
    return {"windows": f'schtasks /Create /TN "Artemis scheduled hunts" /SC DAILY /ST {at} /TR "{run.replace(chr(34), chr(92) + chr(34))}"',
            "cron": f"{int(mm)} {int(hh)} * * * {run}"}
