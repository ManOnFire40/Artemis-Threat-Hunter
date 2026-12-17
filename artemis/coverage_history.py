"""ATT&CK coverage over time: a snapshot per month of what each platform can hunt, for a progress report.

A snapshot holds, for every platform, the techniques that have at least one runnable hunt query (built-in, your
own hunts, converted Sigma), the ones your saved rule library covers, and the ones an attack simulation check proved
(atomic.status). Artemis takes a snapshot when the Coverage tab opens (at most one a day; the month keeps its last
one), or when the analyst asks. <data>/coverage-history/<YYYY-MM>.json.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

DIR = "coverage-history"
_MONTH = re.compile(r"^\d{4}-\d{2}$")
TACTIC_ORDER = ("Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Defense Evasion", "Stealth", "Defense Impairment", "Credential Access",
                "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _month(dt: datetime | None = None) -> str:
    return (dt or _now()).astimezone().strftime("%Y-%m")


def take(base, platforms: dict, catalog: list, validated: dict | None = None, library: dict | None = None,
         when: datetime | None = None) -> dict:
    """Save this month's snapshot. platforms: {target id: {"label", "covered": [technique ids]}};
    catalog: [{id, name, tactics}]; validated: {target id: [technique ids]}; library: {target id: [ids]}."""
    when = when or _now()
    tactics: dict[str, int] = {}
    for t in catalog:
        for tac in t.get("tactics") or ["Other"]:
            tactics[tac] = tactics.get(tac, 0) + 1
    snap = {"month": _month(when), "taken": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "catalog_size": len(catalog),
            "tactic_totals": tactics, "platforms": {}}
    for pid, p in platforms.items():
        snap["platforms"][pid] = {"label": p.get("label", pid), "covered": sorted(set(p.get("covered") or [])),
                                  "validated": sorted(set((validated or {}).get(pid) or [])),
                                  "library": sorted(set((library or {}).get(pid) or []))}
    _atomic_write(Path(base) / DIR / f"{snap['month']}.json", json.dumps(snap, ensure_ascii=False) + "\n")
    return snap


def months(base) -> list[str]:
    return sorted(p.stem for p in (Path(base) / DIR).glob("*.json") if _MONTH.match(p.stem))


def load(base, month: str) -> dict | None:
    if not _MONTH.match(month or ""):
        return None
    try:
        return json.loads((Path(base) / DIR / f"{month}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def taken_today(base) -> bool:
    snap = load(base, _month())
    return bool(snap) and snap.get("taken", "")[:10] == _now().strftime("%Y-%m-%d")


def history(base, target_id: str, catalog: list, last: int = 12) -> dict:
    """Month by month for one platform: techniques covered (total and per tactic), validated, new and lost."""
    tac_of = {t["id"]: (t.get("tactics") or ["Other"]) for t in catalog}
    totals: dict[str, int] = {}
    for t in catalog:
        for tac in t.get("tactics") or ["Other"]:
            totals[tac] = totals.get(tac, 0) + 1
    rows, prev = [], None
    for m in months(base)[-last:]:
        snap = load(base, m) or {}
        p = (snap.get("platforms") or {}).get(target_id)
        if p is None:
            continue
        cov = set(p.get("covered") or [])
        by_tac: dict[str, int] = {}
        for tid in cov:
            for tac in tac_of.get(tid, ["Other"]):
                by_tac[tac] = by_tac.get(tac, 0) + 1
        rows.append({"month": m, "taken": snap.get("taken"), "covered": len(cov), "by_tactic": by_tac,
                     "validated": len(p.get("validated") or []), "library": len(p.get("library") or []),
                     "new": sorted(cov - prev) if prev is not None else [],
                     "lost": sorted(prev - cov) if prev is not None else []})
        prev = cov
    tactics = [t for t in TACTIC_ORDER if t in totals] + sorted(t for t in totals if t not in TACTIC_ORDER)
    return {"target_id": target_id, "months": rows, "tactics": tactics, "tactic_totals": totals,
            "catalog_size": len(catalog)}


def blocks(h: dict, label: str, names: dict) -> list:
    """The management report (brief_pdf blocks): progress tiles, the tactic heatmap by month, new techniques."""
    ms = h["months"]
    if not ms:
        return [("p", "No coverage snapshot yet for this platform. Open the Coverage tab to take the first one.")]
    first, last = ms[0], ms[-1]
    size = h["catalog_size"] or 1
    out = [("tiles", [(f"{last['covered']}", f"techniques huntable ({last['covered'] * 100 // size}% of ATT&CK)"),
                      (f"{last['covered'] - first['covered']:+d}", f"since {first['month']}"),
                      (str(last["validated"]), "proven by attack simulation"),
                      (str(len(ms)), "months tracked")]),
           ("h", "Coverage by tactic, month by month"),
           ("p", "Each cell is the share of the tactic's ATT&CK techniques that Artemis can hunt on " + label +
                 " at the end of that month (techniques covered / techniques in the tactic)."),
           ("heat", [m["month"] for m in ms],
            [(f"{tac} ({h['tactic_totals'].get(tac, 0)})",
              [((m["by_tactic"].get(tac, 0) / h["tactic_totals"][tac]) if h["tactic_totals"].get(tac) else None,
                str(m["by_tactic"].get(tac, 0))) for m in ms]) for tac in h["tactics"]]),
           ("h", "Month by month"),
           ("table", ["Month", "Huntable", "Change", "Proven by simulation", "Saved rules"],
            [[m["month"], m["covered"], (f"+{len(m['new'])}" if m["new"] else "0") + (f" / -{len(m['lost'])}" if m["lost"] else ""),
              m["validated"], m["library"]] for m in ms], [0.2, 0.18, 0.2, 0.24, 0.18])]
    gained = [t for m in ms[1:] for t in m["new"]]
    if gained:
        out += [("h", "Techniques added over the period"),
                ("bullets", [f"{t} {names.get(t, '')}".strip() for t in gained[:60]])]
    lost = [t for m in ms[1:] for t in m["lost"]]
    if lost:
        out += [("h", "Techniques no longer covered"),
                ("note", "A hunt was deleted or a platform mapping changed."),
                ("bullets", [f"{t} {names.get(t, '')}".strip() for t in lost[:40]])]
    return out


def csv_text(h: dict) -> str:
    cols = ["month", "covered", "validated", "library", "new", "lost"] + h["tactics"]
    lines = [",".join(f'"{c}"' for c in cols)]
    for m in h["months"]:
        vals = [m["month"], m["covered"], m["validated"], m["library"], len(m["new"]), len(m["lost"])]
        vals += [m["by_tactic"].get(t, 0) for t in h["tactics"]]
        lines.append(",".join(str(v) for v in vals))
    return "\n".join(lines) + "\n"
