"""Detection drift alerts: warn when a SIEM log source or field that hunts and rules depend on stops sending data.

A Connect SIEM environment keeps the discovery it was built from (sources, the event ids seen in each, their
counts and field names): that is the baseline. A drift check compares a fresh discovery of the same SIEM (live,
read-only, or imported from the same export queries) with it:

  stopped   a source an event kind is mapped to had events, and now has none (or the event ids the kind reads
            from it no longer arrive)
  dropped   it still sends, but under a fifth of its baseline rate (rates are per hour, so a 24 h check compares
            fairly with a 7 day baseline)
  field     a field the environment maps (CommandLine, TargetFilename ...) was seen in the source and is now gone
  new       a source the baseline did not have (information only)

Each finding names what depends on it: the hunts on that event kind for the environment, and the scheduled hunts
that run on it. Checks are kept in <data>/drift/<environment>.json (the last 50)."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

DIR = "drift"
DROP_RATIO = 0.2
KEEP = 50


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def window_hours(w) -> float | None:
    """'-7d', '7d', '24h', '-24h@h', 'LAST 24 HOURS', 'now-7d' -> hours."""
    m = re.search(r"(\d+)\s*(d|day|days|h|hour|hours|w|week|weeks|m|min|minutes)\b", str(w or "").lower())
    if not m:
        return None
    n, u = int(m.group(1)), m.group(2)
    return n * {"d": 24, "day": 24, "days": 24, "h": 1, "hour": 1, "hours": 1, "w": 168, "week": 168, "weeks": 168,
                "m": 1 / 60, "min": 1 / 60, "minutes": 1 / 60}[u]


def _sources(inv: dict) -> dict:
    return {s["id"]: s for s in (inv or {}).get("sources") or []}


def _count(src: dict, codes: list) -> int:
    if not src:
        return 0
    if codes and src.get("codes"):
        return sum(int(src["codes"].get(c, 0)) for c in codes)
    return int(src.get("count") or 0)


def check(profile: dict, new_inv: dict, knowledge: dict, depends: dict | None = None) -> dict:
    """Findings for an environment profile against a new discovery. depends: {event kind: {"hunts": n,
    "scheduled": [names]}} and {"fields": {field: n hunts}}."""
    env = profile.get("environment") or {}
    base_inv = env.get("inventory") or {}
    mapping = env.get("mapping") or {}
    if (new_inv or {}).get("platform") and base_inv.get("platform") and new_inv["platform"] != base_inv["platform"]:
        raise ValueError(f"this discovery is from {new_inv['platform']}, the environment is {base_inv['platform']}")
    depends = depends or {}
    old, new = _sources(base_inv), _sources(new_inv)
    h_old = window_hours((base_inv.get("meta") or {}).get("window")) or 24 * 7
    h_new = window_hours((new_inv.get("meta") or {}).get("window")) or h_old
    kinds_k = (knowledge or {}).get("kinds") or {}
    findings, seen_src, seen_field = [], set(), set()
    for kind, entry in (mapping.get("kinds") or {}).items():
        if entry.get("status") in ("unsupported", "off"):
            continue
        codes = [str(c) for c in (kinds_k.get(kind) or {}).get("codes") or []]
        dep = depends.get(kind) or {}
        for sid in entry.get("sources") or []:
            if sid not in old:
                continue
            seen_src.add(sid)
            b, n = _count(old[sid], codes), _count(new.get(sid), codes)
            if b <= 0:
                continue
            rate_b, rate_n = b / h_old, n / h_new
            name = old[sid].get("name") or sid
            what = (" (event ids " + ", ".join(c for c in codes if c in (old[sid].get("codes") or {})) + ")") if codes and old[sid].get("codes") else ""
            if n == 0:
                findings.append({"level": "stopped", "kind": kind, "source": name, "source_id": sid,
                                 "baseline": b, "now": 0, "rate_baseline": round(rate_b, 2), "rate_now": 0,
                                 "text": f"{name}{what} stopped sending {kind.replace('_', ' ')} events",
                                 "hunts": dep.get("hunts", 0), "scheduled": dep.get("scheduled") or []})
            elif rate_n < rate_b * DROP_RATIO:
                findings.append({"level": "dropped", "kind": kind, "source": name, "source_id": sid,
                                 "baseline": b, "now": n, "rate_baseline": round(rate_b, 2), "rate_now": round(rate_n, 2),
                                 "text": f"{name}{what} sends {round(100 * rate_n / rate_b)}% of its usual "
                                         f"{kind.replace('_', ' ')} events",
                                 "hunts": dep.get("hunts", 0), "scheduled": dep.get("scheduled") or []})
            # fields this source carried that the environment maps
            of, nf = set(old[sid].get("fields") or []), set((new.get(sid) or {}).get("fields") or [])
            if of and nf and n > 0:
                for f, val in _mapped_fields(mapping, kind).items():
                    if val in of and val not in nf and (sid, val) not in seen_field:
                        seen_field.add((sid, val))
                        findings.append({"level": "field", "kind": kind, "source": name, "source_id": sid,
                                         "field": val, "artemis_field": f,
                                         "text": f"{name} no longer has the field {val} ({f})",
                                         "hunts": (depends.get("fields") or {}).get(f, 0), "scheduled": []})
    for sid, s in new.items():
        if sid not in old and int(s.get("count") or 0) > 0:
            findings.append({"level": "new", "source": s.get("name") or sid, "source_id": sid, "now": s.get("count"),
                             "text": f"New source {s.get('name') or sid}: map it in Connect SIEM to hunt in it",
                             "hunts": 0, "scheduled": []})
    order = {"stopped": 0, "dropped": 1, "field": 2, "new": 3}
    findings.sort(key=lambda f: (order[f["level"]], -(f.get("hunts") or 0)))
    counts = {k: sum(1 for f in findings if f["level"] == k) for k in order}
    return {"checked": _now(), "environment": profile.get("label") or profile.get("id"), "profile_id": profile.get("id"),
            "baseline_built": env.get("built") or "", "baseline_window": (base_inv.get("meta") or {}).get("window") or "",
            "window": (new_inv.get("meta") or {}).get("window") or "", "findings": findings, "counts": counts,
            "ok": not (counts["stopped"] or counts["dropped"] or counts["field"]),
            "sources_checked": len(seen_src)}


def _mapped_fields(mapping: dict, kind: str) -> dict:
    out = {}
    for f, e in (mapping.get("fields") or {}).items():
        v = e.get("value") if isinstance(e, dict) else e
        if isinstance(v, str) and v:
            out[f] = v
    for f, e in ((mapping.get("overrides") or {}).get(kind) or {}).items():
        v = e.get("value") if isinstance(e, dict) else e
        if isinstance(v, str) and v:
            out[f] = v
    return out


def depends(store, target_id: str, schedules: list, version_fields: dict | None = None) -> dict:
    """How many hunts read each event kind (and each mapped field) on `target_id`; scheduled hunts per kind."""
    out, fields = {}, {}
    for t in store.technique_list():
        for c in store.get_cards(target_id, t["id"]) or []:
            if not c.get("query") or not c.get("event"):
                continue
            d = out.setdefault(c["event"], {"hunts": 0, "scheduled": []})
            d["hunts"] += 1
            for f, v in (version_fields or {}).items():
                if v and v in c["query"]:
                    fields[f] = fields.get(f, 0) + 1
    for h in schedules or []:
        if h.get("target_id") != target_id:
            continue
        ev = h.get("event") or ""
        if not ev:
            for c in store.get_cards(target_id, h.get("technique_id") or "") or []:
                if c.get("query") and c["query"].strip() == str(h.get("query") or "").strip():
                    ev = c.get("event") or ""
                    break
        if ev:
            out.setdefault(ev, {"hunts": 0, "scheduled": []})["scheduled"].append(h.get("name") or h.get("title") or h.get("id"))
    out["fields"] = fields
    return out


def _path(base, profile_id: str) -> Path:
    d = Path(base) / DIR
    d.mkdir(parents=True, exist_ok=True)
    return d / (re.sub(r"[^A-Za-z0-9_.-]", "_", profile_id)[:120] + ".json")


def history(base, profile_id: str) -> list:
    try:
        return json.loads(_path(base, profile_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def save(base, profile_id: str, result: dict) -> None:
    h = [result] + history(base, profile_id)
    _atomic_write(_path(base, profile_id), json.dumps(h[:KEEP], ensure_ascii=False))


def latest(base) -> list:
    """The last check of every environment (for the alert banner)."""
    d = Path(base) / DIR
    out = []
    if d.is_dir():
        for f in d.glob("*.json"):
            try:
                h = json.loads(f.read_text(encoding="utf-8"))
                if h:
                    out.append(h[0])
            except (OSError, ValueError):
                continue
    return out


def markdown(r: dict) -> str:
    lines = [f"# Detection drift: {r['environment']}", "",
             f"Checked {r['checked']} against the baseline of {r['baseline_built'] or 'the environment'}.", ""]
    if r["ok"]:
        lines.append("No source or field the hunts depend on has stopped.")
    for f in r["findings"]:
        dep = f" ({f['hunts']} hunts depend on it" + (f"; scheduled: {', '.join(f['scheduled'])}" if f.get("scheduled") else "") + ")" if f.get("hunts") or f.get("scheduled") else ""
        lines.append(f"- **{f['level']}**: {f['text']}{dep}")
    return "\n".join(lines) + "\n"
