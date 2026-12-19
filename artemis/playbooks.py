"""Hunt playbooks: several hunts chained into one guided flow ("ransomware precursors").

A playbook is an ordered list of stages; each stage names ATT&CK techniques and what to look for. Running a stage
builds its hunt plan on the chosen platform (artemis.hypothesis), the analyst records the outcome (hits, nothing
found, data missing) with a note, and moves on. A run keeps every outcome, so it can be resumed and saved as a
report. Built-in playbooks are in content/playbooks.yaml; your own are in <data>/playbooks/, runs in
<data>/playbook-runs/."""
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis.myhunts import _atomic_write

DIR = "playbooks"
RUNS = "playbook-runs"
OUTCOMES = {"hits": "Hits found", "nothing": "Nothing found", "no_data": "Data missing", "skipped": "Skipped"}
GATES = ("always", "if_hits")
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,60}$")
_RUN = re.compile(r"^run-[a-f0-9]{12}$")
_TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")
MAX_STAGES = 20


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(v, limit: int) -> str:
    return re.sub(r"\s+", " ", str(v or "")).strip()[:limit]


def builtin(content_dir) -> list[dict]:
    p = Path(content_dir) / "playbooks.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8")) if p.is_file() else {}
    return [dict(clean(x), builtin=True) for x in (data or {}).get("playbooks") or []]


def clean(pb: dict) -> dict:
    if not isinstance(pb, dict):
        raise ValueError("a playbook must be a mapping")
    name = _text(pb.get("name"), 120)
    if not name:
        raise ValueError("give the playbook a name")
    pid = str(pb.get("id") or "").strip() or re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:50]
    if not _ID.match(pid):
        raise ValueError("the playbook id may use lower-case letters, digits and dashes")
    stages = []
    for i, s in enumerate((pb.get("stages") or [])[:MAX_STAGES], 1):
        if not isinstance(s, dict):
            continue
        techs = []
        for t in s.get("techniques") or []:
            t = str(t).strip().upper()
            if _TECH.match(t) and t not in techs:
                techs.append(t)
        if not techs:
            raise ValueError(f"stage {i} needs at least one ATT&CK technique id")
        gate = s.get("gate") if s.get("gate") in GATES else "always"
        stages.append({"title": _text(s.get("title"), 120) or f"Stage {i}", "goal": _text(s.get("goal"), 500),
                       "techniques": techs[:20], "gate": gate})
    if not stages:
        raise ValueError("a playbook needs at least one stage")
    return {"id": pid, "name": name, "summary": _text(pb.get("summary"), 800),
            "tags": [_text(t, 30) for t in pb.get("tags") or [] if _text(t, 30)][:8], "stages": stages}


def _dir(base) -> Path:
    d = Path(base) / DIR
    d.mkdir(parents=True, exist_ok=True)
    return d


def mine(base) -> list[dict]:
    if base is None:
        return []
    out = []
    for f in sorted(_dir(base).glob("*.json")):
        try:
            out.append(dict(clean(json.loads(f.read_text(encoding="utf-8"))), builtin=False))
        except Exception:
            continue
    return out


def all_playbooks(content_dir, base) -> list[dict]:
    own = mine(base)
    ids = {p["id"] for p in own}
    return own + [p for p in builtin(content_dir) if p["id"] not in ids]


def get(content_dir, base, pid: str) -> dict:
    p = next((x for x in all_playbooks(content_dir, base) if x["id"] == pid), None)
    if p is None:
        raise ValueError("unknown playbook")
    return p


def save(base, pb: dict) -> dict:
    pb = clean(pb)
    _atomic_write(_dir(base) / f"{pb['id']}.json", json.dumps(pb, indent=1, ensure_ascii=False))
    return dict(pb, builtin=False)


def delete(base, pid: str) -> bool:
    if not _ID.match(str(pid or "")):
        raise ValueError("unknown playbook")
    f = _dir(base) / f"{pid}.json"
    if not f.is_file():
        raise ValueError("only your own playbooks can be deleted (a built-in one comes back)")
    f.unlink()
    return True


# ---------------------------------------------------------------------------------------------- runs

def _runs_dir(base) -> Path:
    d = Path(base) / RUNS
    d.mkdir(parents=True, exist_ok=True)
    return d


def start(base, pb: dict, target_id: str, target_label: str, analyst: str = "") -> dict:
    run = {"id": "run-" + secrets.token_hex(6), "playbook": pb["id"], "name": pb["name"], "target_id": target_id,
           "target_label": target_label, "analyst": _text(analyst, 80), "started": _now(), "updated": _now(),
           "finished": "", "stages": [{"title": s["title"], "outcome": "", "note": "", "at": ""} for s in pb["stages"]],
           "snapshot": pb}
    _write_run(base, run)
    return run


def _write_run(base, run: dict) -> None:
    _atomic_write(_runs_dir(base) / f"{run['id']}.json", json.dumps(run, indent=1, ensure_ascii=False))


def load_run(base, rid: str) -> dict:
    if not _RUN.match(str(rid or "")):
        raise ValueError("unknown playbook run")
    f = _runs_dir(base) / f"{rid}.json"
    if not f.is_file():
        raise ValueError("that playbook run no longer exists")
    return json.loads(f.read_text(encoding="utf-8"))


def record(base, rid: str, stage: int, outcome: str, note: str = "") -> dict:
    run = load_run(base, rid)
    if not isinstance(stage, int) or not 0 <= stage < len(run["stages"]):
        raise ValueError("unknown stage")
    if outcome not in OUTCOMES and outcome != "":
        raise ValueError("outcome must be hits, nothing, no_data or skipped")
    st = run["stages"][stage]
    st.update(outcome=outcome, note=_text(note, 2000), at=_now() if outcome else "")
    run["updated"] = _now()
    run["finished"] = _now() if all(s["outcome"] for s in run["stages"]) else ""
    _write_run(base, run)
    return run


def runs(base, limit: int = 100) -> list[dict]:
    out = []
    for f in _runs_dir(base).glob("run-*.json"):
        try:
            r = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        done = sum(1 for s in r["stages"] if s["outcome"])
        out.append({"id": r["id"], "playbook": r["playbook"], "name": r["name"], "target_label": r.get("target_label"),
                    "target_id": r.get("target_id"), "started": r["started"], "updated": r.get("updated"),
                    "finished": r.get("finished") or "", "done": done, "stages": len(r["stages"]),
                    "hits": sum(1 for s in r["stages"] if s["outcome"] == "hits"), "analyst": r.get("analyst") or ""})
    out.sort(key=lambda r: r["updated"] or "", reverse=True)
    return out[:limit]


def delete_run(base, rid: str) -> None:
    load_run(base, rid)
    (_runs_dir(base) / f"{rid}.json").unlink()


def verdict(run: dict) -> str:
    hits = [s["title"] for s in run["stages"] if s["outcome"] == "hits"]
    missing = [s["title"] for s in run["stages"] if s["outcome"] == "no_data"]
    if hits:
        return "Activity found in: " + ", ".join(hits) + ". Open a case and investigate."
    if not all(s["outcome"] for s in run["stages"]):
        return "In progress."
    if missing:
        return "Nothing found, but data was missing for: " + ", ".join(missing) + ". The result is inconclusive there."
    return "Nothing found in any stage."


def report_blocks(run: dict, plans: list) -> tuple[str, str, list]:
    """(title, subtitle, blocks) for brief_pdf; plans: the hunt plan of each stage (or None)."""
    title = f"Hunt playbook: {run['name']}"
    sub = " · ".join(x for x in [run.get("target_label"), "started " + run["started"][:10],
                                  ("by " + run["analyst"]) if run.get("analyst") else ""] if x)
    n = len(run["stages"])
    blocks = [("tiles", [(str(n), "stages"), (str(sum(1 for s in run["stages"] if s["outcome"])), "done"),
                         (str(sum(1 for s in run["stages"] if s["outcome"] == "hits")), "with hits"),
                         (str(sum(1 for s in run["stages"] if s["outcome"] == "no_data")), "data missing")]),
              ("h", "Verdict"), ("p", verdict(run))]
    if (run.get("snapshot") or {}).get("summary"):
        blocks += [("p", run["snapshot"]["summary"])]
    blocks += [("h", "Stages"), ("table", ["#", "Stage", "Outcome", "Note"],
                                [(str(i), s["title"], OUTCOMES.get(s["outcome"], "Not run"), s["note"] or "")
                                 for i, s in enumerate(run["stages"], 1)], [0.06, 0.30, 0.16, 0.48])]
    for i, (s, plan) in enumerate(zip(run["stages"], plans), 1):
        blocks.append(("h", f"Stage {i}: {s['title']}"))
        stage = (run.get("snapshot") or {}).get("stages", [{}] * n)[i - 1] if run.get("snapshot") else {}
        if stage.get("goal"):
            blocks.append(("p", stage["goal"]))
        blocks.append(("note", "Outcome: " + OUTCOMES.get(s["outcome"], "Not run") + (f". {s['note']}" if s["note"] else "")))
        if plan and not plan.get("error"):
            for st in plan["steps"][:8]:
                blocks += [("note", f"{st['technique_id']} {st['technique_name']}: {st['card']['title']}"),
                           ("code", st["card"]["query"])]
    return title, sub, blocks
