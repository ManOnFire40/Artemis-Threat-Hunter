"""Cases: case notes and evidence for one investigation, and the hunt report built from them.

Each case is one JSON file in <data dir>/my-cases/:

  name, status (open | closed), summary        what the investigation is about, in the analyst's words
  queries    the hunt queries whose hits were saved (title, technique, platform, the query text, when, hit count)
  evidence   saved hits: one row of a query's results (columns and values), or a pasted log line, each tagged
             true positive, false positive or not reviewed, with a note
  timeline   what happened, oldest first: notes the analyst adds (with the time it happened, if given) and the
             entries Artemis adds itself (case opened, hits saved, a tag changed, case closed)

report_blocks()  the case as a hunt report: findings, queries, evidence and timeline
markdown() / pdf()  that report as Markdown or as a PDF (artemis.pdfwriter, no dependency)
"""
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

DIR = "my-cases"
STATUSES = ("open", "closed")
TAGS = ("unreviewed", "true_positive", "false_positive")
TAG_LABELS = {"unreviewed": "Not reviewed", "true_positive": "True positive", "false_positive": "False positive"}
_ID = re.compile(r"^case_[a-z0-9_]{1,80}$")
_TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")
MAX_TEXT = 20_000
MAX_ROWS = 500          # rows saved at once
MAX_EVIDENCE = 5_000    # rows in one case
MAX_CELL = 4_000
MAX_COLS = 60


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _text(v, name: str, limit: int = 500) -> str:
    if v is None:
        return ""
    if not isinstance(v, str):
        raise ValueError(f"{name} must be text")
    v = v.strip()
    if len(v) > limit:
        raise ValueError(f"{name} is longer than {limit} characters")
    return v


def _stamp(v) -> str | None:
    """An ISO time the analyst gave (2026-12-10T14:02, with or without seconds or zone), as UTC text."""
    if v in (None, ""):
        return None
    if not isinstance(v, str):
        raise ValueError("the time must be text")
    try:
        dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{v!r} is not a date and time (2026-12-10 14:02)")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _uid(prefix: str) -> str:
    return f"{prefix}{uuid.uuid4().hex[:8]}"


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:40] or "case"


def _dir(base: Path) -> Path:
    return Path(base) / DIR


def _path(base: Path, cid: str) -> Path:
    if not isinstance(cid, str) or not _ID.match(cid):
        raise ValueError("unknown case")
    return _dir(base) / f"{cid}.json"


def _write(base: Path, case: dict) -> dict:
    case["modified"] = _now()
    _atomic_write(_path(base, case["id"]), json.dumps(case, indent=2, ensure_ascii=False) + "\n")
    return case


def _log(case: dict, kind: str, text: str, at: str | None = None, ref: str | None = None) -> dict:
    entry = {"id": _uid("t_"), "at": at or _now(), "logged": _now(), "kind": kind, "text": text}
    if ref:
        entry["ref"] = ref
    case.setdefault("timeline", []).append(entry)
    return entry


def load(base: Path, cid: str) -> dict:
    p = _path(base, cid)
    if not p.is_file():
        raise ValueError("this case no longer exists")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("evidence"), list):
        raise ValueError(f"{p.name} is not a case file")
    data["id"] = cid
    data.setdefault("queries", [])
    data.setdefault("timeline", [])
    return data


def counts(case: dict) -> dict:
    out = {t: 0 for t in TAGS}
    for e in case.get("evidence", []):
        out[e.get("tag") if e.get("tag") in out else "unreviewed"] += 1
    out["evidence"] = len(case.get("evidence", []))
    out["queries"] = len(case.get("queries", []))
    out["notes"] = sum(1 for t in case.get("timeline", []) if t.get("kind") == "note")
    return out


def list_all(base: Path | None) -> tuple[list[dict], list[str]]:
    """Summaries, open cases first and then newest first, and the files that could not be read."""
    if base is None or not _dir(base).is_dir():
        return [], []
    out, errors = [], []
    for p in sorted(_dir(base).glob("case_*.json")):
        try:
            c = load(base, p.stem)
            out.append({"id": c["id"], "name": c.get("name") or p.stem, "status": c.get("status") or "open",
                        "modified": c.get("modified") or "", "counts": counts(c)})
        except Exception as e:
            errors.append(f"{p.name}: {e}")
    out.sort(key=lambda c: c["modified"], reverse=True)
    out.sort(key=lambda c: c["status"] != "open")
    return out, errors


def _last_analyst(base: Path) -> str:
    """The analyst named on the most recently changed case: a new case starts with it."""
    best = ("", "")
    if base is None or not _dir(base).is_dir():
        return ""
    for p in _dir(base).glob("case_*.json"):
        try:
            c = load(base, p.stem)
        except Exception:
            continue
        if c.get("analyst") and (c.get("modified") or "") > best[0]:
            best = (c.get("modified") or "", c["analyst"])
    return best[1]


def save(base: Path, data: dict) -> dict:
    """Create a case, or change its name, analyst, summary or status."""
    if not isinstance(data, dict):
        raise ValueError("a case must be a mapping")
    cid = data.get("id")
    case = load(base, cid) if cid else None
    name = _text(data.get("name"), "name", 120) if "name" in data or case is None else case["name"]
    if not name:
        raise ValueError("give the case a name")
    status = data.get("status", case["status"] if case else "open")
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r}")
    if case is None:
        case = {"id": f"case_{_slug(name)}_{uuid.uuid4().hex[:6]}", "name": name, "status": status,
                "summary": _text(data.get("summary"), "summary", MAX_TEXT), "created": _now(), "modified": _now(),
                "queries": [], "evidence": [], "timeline": []}
        _log(case, "opened", f"Case opened: {name}")
        if campaign := _text(data.get("campaign"), "campaign", 200):
            case["campaign"] = campaign
        analyst = _text(data.get("analyst"), "analyst", 120) if "analyst" in data else _last_analyst(base)
        if analyst:
            case["analyst"] = analyst
    else:
        if "analyst" in data:
            case["analyst"] = _text(data.get("analyst"), "analyst", 120)
        if name != case["name"]:
            _log(case, "renamed", f"Renamed from {case['name']} to {name}")
            case["name"] = name
        if "summary" in data:
            case["summary"] = _text(data.get("summary"), "summary", MAX_TEXT)
        if status != case["status"]:
            _log(case, "status", "Case closed" if status == "closed" else "Case reopened")
            case["status"] = status
    return _write(base, case)


def delete(base: Path, cid: str) -> None:
    p = _path(base, cid)
    if p.is_file():
        p.unlink()


def add_note(base: Path, cid: str, text: str, at: str | None = None) -> dict:
    case = load(base, cid)
    text = _text(text, "note", MAX_TEXT)
    if not text:
        raise ValueError("write the note first")
    _log(case, "note", text, _stamp(at))
    return _write(base, case)


def _cell(v) -> str:
    s = "" if v is None else v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return s[:MAX_CELL]


def add_hits(base: Path, cid: str, run: dict) -> dict:
    """Save hits from a Run result: run = {title, technique_id, technique_name, target_id, platform_label, query,
    window_label, count, columns, rows}. Each row becomes one evidence item, not reviewed yet."""
    case = load(base, cid)
    if not isinstance(run, dict):
        raise ValueError("expected the run result")
    cols = run.get("columns") or []
    rows = run.get("rows") or []
    if not isinstance(cols, list) or not isinstance(rows, list):
        raise ValueError("columns and rows must be lists")
    if not rows:
        raise ValueError("no rows to save")
    if len(rows) > MAX_ROWS:
        raise ValueError(f"save at most {MAX_ROWS} rows at a time")
    if len(case["evidence"]) + len(rows) > MAX_EVIDENCE:
        raise ValueError(f"a case holds at most {MAX_EVIDENCE} evidence rows")
    cols = [_cell(c)[:200] for c in cols[:MAX_COLS]]
    tid = _text(run.get("technique_id"), "technique", 20).upper()
    q = {"id": _uid("q_"), "title": _text(run.get("title"), "title", 300) or "Query",
         "technique_id": tid if _TECH.match(tid) else "",
         "technique_name": _text(run.get("technique_name"), "technique name", 300),
         "target_id": _text(run.get("target_id"), "platform", 100),
         "platform_label": _text(run.get("platform_label"), "platform", 200),
         "query": _text(run.get("query"), "query", 200_000),
         "window_label": _text(run.get("window_label"), "time range", 100),
         "count": run.get("count") if isinstance(run.get("count"), int) else len(rows),
         "ran": _now()}
    # The same query saved again (more rows of one run) keeps one entry.
    same = next((x for x in case["queries"] if x["query"] == q["query"] and x["target_id"] == q["target_id"]), None)
    if same:
        same.update({k: q[k] for k in ("count", "window_label", "ran")})
        q = same
    else:
        case["queries"].append(q)
    for r in rows:
        if not isinstance(r, list):
            raise ValueError("each row must be a list of values")
        case["evidence"].append({"id": _uid("e_"), "query_id": q["id"], "columns": cols,
                                 "values": [_cell(v) for v in r[:MAX_COLS]], "tag": "unreviewed", "note": "",
                                 "added": _now()})
    where = f" on {q['platform_label']}" if q["platform_label"] else ""
    _log(case, "evidence", f"Saved {len(rows)} hit{'s' if len(rows) != 1 else ''} from {q['title']}{where}", ref=q["id"])
    return _write(base, case)


def add_evidence(base: Path, cid: str, text: str, note: str = "", tag: str = "unreviewed") -> dict:
    """Evidence pasted by hand: a log line, an EDR alert, a file hash with context."""
    case = load(base, cid)
    text = _text(text, "evidence", MAX_CELL)
    if not text:
        raise ValueError("paste the evidence first")
    if tag not in TAGS:
        raise ValueError(f"unknown tag {tag!r}")
    if len(case["evidence"]) >= MAX_EVIDENCE:
        raise ValueError(f"a case holds at most {MAX_EVIDENCE} evidence rows")
    e = {"id": _uid("e_"), "query_id": None, "columns": ["evidence"], "values": [text], "tag": tag,
         "note": _text(note, "note", 2000), "added": _now()}
    case["evidence"].append(e)
    _log(case, "evidence", "Added evidence by hand: " + (text[:80] + ("…" if len(text) > 80 else "")), ref=e["id"])
    return _write(base, case)


def tag(base: Path, cid: str, evidence_id: str, tag_value: str | None = None, note: str | None = None) -> dict:
    case = load(base, cid)
    e = next((x for x in case["evidence"] if x["id"] == evidence_id), None)
    if e is None:
        raise ValueError("this evidence is no longer in the case")
    if tag_value is not None:
        if tag_value not in TAGS:
            raise ValueError(f"unknown tag {tag_value!r}")
        if tag_value != e["tag"]:
            _log(case, "tag", f"Marked {_evidence_label(case, e)} as {TAG_LABELS[tag_value].lower()}", ref=e["id"])
            e["tag"] = tag_value
    if note is not None:
        e["note"] = _text(note, "note", 2000)
    return _write(base, case)


def remove(base: Path, cid: str, kind: str, entry_id: str) -> dict:
    """Remove one evidence item or one note."""
    case = load(base, cid)
    if kind == "evidence":
        before = len(case["evidence"])
        case["evidence"] = [e for e in case["evidence"] if e["id"] != entry_id]
        if len(case["evidence"]) == before:
            raise ValueError("this evidence is no longer in the case")
        used = {e.get("query_id") for e in case["evidence"]}
        case["queries"] = [q for q in case["queries"] if q["id"] in used]
        _log(case, "removed", "Removed one evidence item")
    elif kind == "note":
        before = len(case["timeline"])
        case["timeline"] = [t for t in case["timeline"] if not (t["id"] == entry_id and t.get("kind") == "note")]
        if len(case["timeline"]) == before:
            raise ValueError("this note is no longer in the case")
    else:
        raise ValueError("kind must be evidence or note")
    return _write(base, case)


def _evidence_label(case: dict, e: dict) -> str:
    idx = next((i for i, x in enumerate(case["evidence"], 1) if x["id"] == e["id"]), 0)
    return f"evidence E{idx}"


def timeline(case: dict) -> list[dict]:
    """Oldest first, by the time it happened (the analyst's time for a note, else when it was logged)."""
    return sorted(case.get("timeline", []), key=lambda t: (t.get("at") or "", t.get("logged") or ""))


# ---------------------------------------------------------------- the hunt report

def _when(stamp: str) -> str:
    return (stamp or "").replace("T", " ").replace("Z", " UTC")


def _key_values(e: dict, limit: int = 12) -> list[tuple[str, str]]:
    pairs = [(c, v) for c, v in zip(e.get("columns") or [], e.get("values") or []) if v not in ("", None)]
    return pairs[:limit]


def report_blocks(case: dict, include_false_positives: bool = True) -> list[tuple]:
    """The report as blocks: ("title"|"h2"|"h3"|"p"|"muted"|"code", text), ("bullets", [text]), ("pairs", [(k, v)])."""
    c = counts(case)
    qs = {q["id"]: q for q in case.get("queries", [])}
    ev = case.get("evidence", [])
    labels = {e["id"]: f"E{i}" for i, e in enumerate(ev, 1)}
    blocks = [("title", f"Hunt report: {case.get('name')}"),
              ("muted", f"Generated by Artemis Threat Hunter on {_when(_now())}"),
              ("pairs", [("Status", "Closed" if case.get("status") == "closed" else "Open")]
              + ([("Analyst", case["analyst"])] if case.get("analyst") else []) + [
                         ("Opened", _when(case.get("created", ""))),
                         ("Last change", _when(case.get("modified", ""))),
                         ("Queries run", str(c["queries"])),
                         ("Evidence", f"{c['evidence']} ({c['true_positive']} true positive, "
                                      f"{c['false_positive']} false positive, {c['unreviewed']} not reviewed)")]
              + ([("Campaign", case["campaign"])] if case.get("campaign") else []))]
    blocks.append(("h2", "Summary"))
    blocks.append(("p", case.get("summary") or "No summary written yet."))

    blocks.append(("h2", "Findings"))
    tps = [e for e in ev if e.get("tag") == "true_positive"]
    if not tps:
        blocks.append(("p", "No evidence is marked as a true positive."))
    for e in tps:
        q = qs.get(e.get("query_id"))
        blocks.append(("h3", f"{labels[e['id']]} · " + (f"{q['title']}" if q else "Added by hand")))
        if e.get("note"):
            blocks.append(("p", e["note"]))
        blocks.append(("pairs", _key_values(e)))

    blocks.append(("h2", "Queries run"))
    if not qs:
        blocks.append(("p", "No query results were saved to this case."))
    for q in case.get("queries", []):
        hits = [labels[e["id"]] for e in ev if e.get("query_id") == q["id"]]
        tech = " ".join(x for x in (q.get("technique_id"), q.get("technique_name")) if x)
        blocks.append(("h3", q["title"]))
        blocks.append(("pairs", [(k, v) for k, v in (
            ("Technique", tech), ("Platform", q.get("platform_label")), ("Time range", q.get("window_label")),
            ("Ran", _when(q.get("ran", ""))), ("Hits", f"{q.get('count')} returned, {len(hits)} saved")) if v]))
        blocks.append(("code", q.get("query") or ""))

    blocks.append(("h2", "Evidence"))
    shown = [e for e in ev if include_false_positives or e.get("tag") != "false_positive"]
    if not shown:
        blocks.append(("p", "No evidence saved."))
    for e in shown:
        q = qs.get(e.get("query_id"))
        head = f"{labels[e['id']]} · {TAG_LABELS.get(e.get('tag'), 'Not reviewed')}"
        blocks.append(("h3", head + (f" · {q['title']}" if q else " · added by hand")))
        if e.get("note"):
            blocks.append(("p", "Note: " + e["note"]))
        blocks.append(("pairs", _key_values(e, 40)))

    blocks.append(("h2", "Timeline"))
    blocks.append(("bullets", [f"{_when(t.get('at', ''))}  {t.get('text', '')}" for t in timeline(case)] or ["Nothing yet."]))
    return blocks


def _md_escape_cell(v: str) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def markdown(case: dict, include_false_positives: bool = True) -> str:
    out = []
    for b in report_blocks(case, include_false_positives):
        kind = b[0]
        if kind == "title":
            out.append(f"# {b[1]}\n")
        elif kind == "h2":
            out.append(f"\n## {b[1]}\n")
        elif kind == "h3":
            out.append(f"\n### {b[1]}\n")
        elif kind == "p":
            out.append(b[1] + "\n")
        elif kind == "muted":
            out.append(f"_{b[1]}_\n")
        elif kind == "code":
            fence = "```"
            while fence in b[1]:
                fence += "`"
            out.append(f"{fence}\n{b[1]}\n{fence}\n")
        elif kind == "bullets":
            out.append("\n".join(f"- {x}" for x in b[1]) + "\n")
        elif kind == "pairs" and b[1]:
            out.append("| Field | Value |\n|---|---|\n" +
                       "\n".join(f"| {_md_escape_cell(k)} | {_md_escape_cell(v)} |" for k, v in b[1]) + "\n")
    return "\n".join(out)


def pdf(case: dict, include_false_positives: bool = True) -> bytes:
    """The designed PDF report (artemis.report_pdf): cover with the verdict at a glance, findings, queries,
    evidence register and timeline."""
    from artemis import report_pdf
    return report_pdf.render(case, include_false_positives)
