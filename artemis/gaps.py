"""Detection gap analysis: the detections already deployed in the analyst's SIEM, mapped to ATT&CK, against what
Artemis can hunt on the same platform.

Detections come from a live, read-only listing (Splunk saved searches, Elastic Security rules, QRadar rules) or
from exported files (Splunk savedsearches.conf or the REST JSON, Elastic rules .ndjson, Sentinel analytics rules
ARM JSON, Sigma rules, or any text / CSV naming technique ids). Each detection is mapped to techniques from its
structured ATT&CK fields when it has them, else from technique ids in its name, description or tags.

Per technique the result is one of:
  covered     a hunt query exists and an enabled detection alerts on it
  gap         huntable but nothing alerts on it: the place to add a detection (or hunt regularly)
  alert_only  a detection alerts on it but Artemis has no hunt query for the platform
  blind       neither
"""
import configparser
import csv
import io
import json
import re

import yaml

TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
MAX_DETECTIONS = 20000
CATEGORIES = ("covered", "gap", "alert_only", "blind")


def _ids(text) -> list[str]:
    if text is None:
        return []
    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False)
    return sorted({m.group(0).upper() for m in TECH_RE.finditer(text)})


def detection(name, techniques, enabled=True, source="", mapped_by="tagged", kind="rule") -> dict:
    return {"name": str(name or "(unnamed)")[:300], "techniques": sorted(set(techniques)), "enabled": bool(enabled),
            "source": source, "mapped_by": mapped_by if techniques else "none", "kind": kind}


def _from_fields(name, structured, loose, **kw) -> dict:
    tids = _ids(structured)
    if tids:
        return detection(name, tids, mapped_by="tagged", **kw)
    return detection(name, _ids(loose), mapped_by="name", **kw)


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------- Splunk

def from_splunk_entries(entries: list) -> list[dict]:
    """GET /services/saved/searches?output_mode=json entries (only alerts and correlation searches count)."""
    out = []
    for e in entries or []:
        c = e.get("content") or {}
        name = e.get("name") or c.get("name")
        scheduled = _truthy(c.get("is_scheduled", "0"))
        correlation = _truthy(c.get("action.correlationsearch.enabled", "0"))
        if not (scheduled or correlation):
            continue  # a report someone runs by hand alerts on nothing
        annotations = c.get("action.correlationsearch.annotations") or ""
        out.append(_from_fields(name, annotations, [name, c.get("description")],
                                enabled=not _truthy(c.get("disabled", "0")), source="Splunk",
                                kind="correlation search" if correlation else "alert"))
    return out


def from_savedsearches_conf(text: str) -> list[dict]:
    cp = configparser.RawConfigParser(strict=False, interpolation=None, delimiters=("=",))
    cp.optionxform = str
    # Continuation lines in .conf end with a backslash.
    cp.read_string(re.sub(r"\\\r?\n", " ", text))
    entries = [{"name": s, "content": dict(cp.items(s))} for s in cp.sections() if s != "default"]
    return from_splunk_entries(entries)


# ---------------------------------------------------------------- Elastic / Sentinel / Sigma

def _elastic_rule(r: dict) -> dict:
    structured = []
    for t in r.get("threat") or []:
        for tech in t.get("technique") or []:
            structured.append(tech.get("id"))
            structured += [s.get("id") for s in tech.get("subtechnique") or []]
    return _from_fields(r.get("name"), [x for x in structured if x], [r.get("name"), r.get("tags"),
                        r.get("description")], enabled=r.get("enabled", True), source="Elastic",
                        kind=f"{r.get('type', 'query')} rule")


def from_elastic(data) -> list[dict]:
    """The _find response ({data: [...]}), a list of rules, or one rule."""
    rules = data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), list) else \
        data if isinstance(data, list) else [data]
    return [_elastic_rule(r) for r in rules if isinstance(r, dict) and r.get("name")]


def from_sentinel(data) -> list[dict]:
    """An analytics-rules export (ARM template with resources[], or a list / value[] of rules)."""
    items = data.get("resources") if isinstance(data, dict) and "resources" in data else \
        data.get("value") if isinstance(data, dict) and "value" in data else data if isinstance(data, list) else [data]
    out = []
    for r in items or []:
        p = (r or {}).get("properties") or {}
        if not p.get("displayName"):
            continue
        structured = (p.get("techniques") or []) + (p.get("subTechniques") or [])
        out.append(_from_fields(p.get("displayName"), structured, [p.get("displayName"), p.get("description")],
                                enabled=p.get("enabled", True), source="Sentinel",
                                kind=f"{str(r.get('kind') or 'analytics').lower()} rule"))
    return out


def from_sigma(text: str) -> list[dict]:
    out = []
    for doc in yaml.safe_load_all(text):
        if isinstance(doc, dict) and doc.get("detection"):
            tags = [t for t in doc.get("tags") or [] if isinstance(t, str) and t.lower().startswith("attack.t")]
            tids = [t.split(".", 1)[1].upper() for t in tags]
            out.append(detection(doc.get("title"), [t for t in tids if TECH_RE.fullmatch(t)],
                                 enabled=str(doc.get("status", "")).lower() not in ("deprecated", "unsupported"),
                                 source="Sigma", mapped_by="tagged", kind="sigma rule"))
    return out


def from_qradar(rules: list) -> list[dict]:
    """GET /api/analytics/rules: QRadar keeps no ATT&CK mapping in the rule, so ids come from rule names."""
    return [detection(r.get("name"), _ids(r.get("name")), enabled=r.get("enabled", True), source="QRadar",
                      mapped_by="name", kind=f"{str(r.get('type') or 'event').lower()} rule")
            for r in rules or [] if isinstance(r, dict) and r.get("name")]


def from_text(text: str, name: str = "") -> list[dict]:
    """CSV with a name column and technique ids anywhere in the row, or plain text: one detection per line."""
    out = []
    rows = list(csv.reader(io.StringIO(text)))
    for row in rows:
        line = ",".join(row)
        tids = _ids(line)
        if tids:
            label = next((c.strip() for c in row if c.strip() and not TECH_RE.fullmatch(c.strip())), "") or name
            out.append(detection(label or line[:80], tids, source=name or "list", mapped_by="listed", kind="listed"))
    return out


def parse_file(name: str, text: str) -> list[dict]:
    """Detect the format of one exported file."""
    s = text.lstrip("﻿").strip()
    low = name.lower()
    if low.endswith(".conf") or re.match(r"\[[^\]]+\]\s*\n", s):
        return from_savedsearches_conf(s)
    if low.endswith(".ndjson") or (s.startswith("{") and "\n{" in s and not s.startswith("{\n")):
        rules = []
        for line in s.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    rules.append(json.loads(line))
                except ValueError:
                    continue
        return from_elastic([r for r in rules if isinstance(r, dict) and r.get("name")])
    if s.startswith("{") or s.startswith("["):
        try:
            data = json.loads(s)
        except ValueError:
            data = None
        if data is not None:
            if isinstance(data, dict) and isinstance(data.get("entry"), list):
                return from_splunk_entries(data["entry"])
            if isinstance(data, dict) and ("resources" in data or "value" in data) or \
                    isinstance(data, list) and data and isinstance(data[0], dict) and "properties" in data[0]:
                return from_sentinel(data)
            if isinstance(data, list) and data and isinstance(data[0], dict) and "rule_id" not in data[0] \
                    and "name" in data[0] and "threat" not in data[0]:
                return from_qradar(data)
            return from_elastic(data)
    if low.endswith((".yml", ".yaml")) or re.search(r"^detection:", s, re.M):
        try:
            got = from_sigma(s)
            if got:
                return got
        except yaml.YAMLError:
            pass
    return from_text(s, name)


# ---------------------------------------------------------------- analysis

def _parent(tid: str) -> str:
    return tid.split(".")[0]


def analyze(detections: list[dict], coverage: dict, techniques: list[dict], include_disabled: bool = False) -> dict:
    """coverage: {technique id: counts} of runnable hunt queries on the platform (CardStore.coverage).
    techniques: the catalog ([{id, name, tactics}]). A rule on a parent technique also alerts on its
    sub-techniques; a rule on a sub-technique does not cover the parent."""
    detections = detections[:MAX_DETECTIONS]
    alerted: dict[str, list[str]] = {}
    for d in detections:
        if not d["enabled"] and not include_disabled:
            continue
        for t in d["techniques"]:
            alerted.setdefault(t, []).append(d["name"])
    rows = []
    counts = {c: 0 for c in CATEGORIES}
    known = {t["id"] for t in techniques}
    for t in techniques:
        tid = t["id"]
        rules = alerted.get(tid, [])
        via_parent = [] if rules or "." not in tid else alerted.get(_parent(tid), [])
        hunts = sum((coverage.get(tid) or {}).values())
        alert = bool(rules or via_parent)
        cat = ("covered" if alert else "gap") if hunts else ("alert_only" if alert else "blind")
        counts[cat] += 1
        rows.append({"id": tid, "name": t.get("name", tid), "tactics": t.get("tactics") or [], "hunts": hunts,
                     "rules": (rules or via_parent)[:20], "rule_count": len(rules or via_parent),
                     "via_parent": bool(via_parent), "category": cat})
    unmapped = [d["name"] for d in detections if not d["techniques"]]
    unknown = sorted({t for d in detections for t in d["techniques"]} - known)
    return {"rows": rows, "counts": counts, "detections": len(detections),
            "enabled": sum(1 for d in detections if d["enabled"]),
            "mapped": sum(1 for d in detections if d["techniques"]),
            "unmapped": unmapped[:200], "unmapped_count": len(unmapped), "unknown_techniques": unknown[:100]}


def report(result: dict, platform_label: str) -> str:
    """A Markdown gap report: the gaps first (huntable, not alerted), by tactic."""
    c = result["counts"]
    lines = [f"# Detection gap analysis: {platform_label}", "",
             f"{result['detections']} detections read ({result['enabled']} enabled, {result['mapped']} mapped to "
             "ATT&CK).", "",
             "| Covered | Gap (huntable, no alert) | Alert only | Neither |", "|---|---|---|---|",
             f"| {c['covered']} | {c['gap']} | {c['alert_only']} | {c['blind']} |", "", "## Gaps", "",
             "Each gap lists MITRE D3FEND countermeasures that act on what the technique uses (inferred from the "
             "D3FEND ontology): put one in place while the detection is written.", ""]
    gaps = [r for r in result["rows"] if r["category"] == "gap"]
    if not gaps:
        lines.append("None: every technique Artemis can hunt here has a detection.")
    by_tactic: dict[str, list] = {}
    for r in gaps:
        by_tactic.setdefault((r["tactics"] or ["Other"])[0], []).append(r)
    for tactic, rows in by_tactic.items():
        lines += [f"### {tactic}", ""]
        for r in rows:
            lines.append(f"- **{r['id']}** {r['name']} ({r['hunts']} hunt quer{'y' if r['hunts'] == 1 else 'ies'})")
            if r.get("d3fend"):
                lines.append("  - D3FEND: " + "; ".join(f"{m['tactic']}: {m['name']} ({m['id']})" for m in r["d3fend"]))
        lines.append("")
    if result["unmapped_count"]:
        lines += ["## Detections without an ATT&CK mapping", ""]
        lines += [f"- {n}" for n in result["unmapped"]]
    return "\n".join(lines).rstrip() + "\n"
