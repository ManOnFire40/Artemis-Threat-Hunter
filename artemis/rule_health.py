"""Backtest a rule before it is exported, and watch the detections already deployed.

Backtest: the rule runs read-only over the last 30 days through the live connection (artemis.siem.live); here the
rows are summarised: how many hits, hits per day, the noisiest values of each column, and an exclusion clause in the
platform's own syntax for each value that alone makes a large share of the hits.

Rule health: how often each deployed rule fired over a period, how many of its closed alerts were false positives
(where the platform records a verdict), and suggested exclusions when one host, user or process makes most of its
alerts. Read from a live connection (Splunk fired alerts, Elastic Security alerts, QRadar offenses) or from an
exported CSV of alerts.
"""
import csv
import io
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

TIME_COLUMNS = ("_time", "@timestamp", "timestamp", "Timestamp", "TimeGenerated", "starttime", "start_time",
                "trigger_time", "time", "date", "created", "eventtime", "EventTime")
SKIP_COLUMNS = {"_raw", "_cd", "_bkt", "_si", "_serial", "_indextime", "_sourcetype", "linecount", "splunk_server",
                "_index", "_id", "_version", "event.original", "message", "payload", "utf8_payload", "punct",
                "timeendpos", "timestartpos", "_kv", "_eventtype_color", "date_hour", "date_mday", "date_minute",
                "date_month", "date_second", "date_wday", "date_year", "date_zone", "ReportId"}
ENTITY_HINTS = ("host", "computer", "device", "hostname", "user", "account", "image", "process", "parent",
                "commandline", "command_line", "processcommandline", "src", "dst", "dest", "source", "ip",
                "domain", "file", "path", "sha256", "hash", "service", "logonid", "initiating")
NOISY_SHARE = 0.4          # one value making this share of the hits is worth excluding (after a review)
NOISY_PER_DAY = 20         # more alerts per day than an analyst can review


def _parse_time(v) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)) or re.fullmatch(r"\d{9,13}(?:\.\d+)?", str(v)):
        x = float(v)
        if x > 1e11:
            x /= 1000.0
        try:
            return datetime.fromtimestamp(x, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(v).strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s[:19], fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _time_column(columns: list[str]) -> str | None:
    lower = {c.lower(): c for c in columns}
    for name in TIME_COLUMNS:
        if name.lower() in lower:
            return lower[name.lower()]
    return None


def _entity_rank(col: str) -> int:
    c = col.lower().replace(".", "").replace("_", "")
    for i, h in enumerate(ENTITY_HINTS):
        if h.replace("_", "") in c:
            return i
    return len(ENTITY_HINTS)


def _esc(v: str, q: str) -> str:
    return v.replace("\\", "\\\\").replace(q, "\\" + q)


def exclusion_clause(dialect: str, column: str, value: str) -> str:
    """One exclusion in the platform's syntax, to add to the query after a review."""
    v = str(value)
    if dialect == "spl":
        col = column if re.fullmatch(r"[\w.]+", column) else f"'{column}'"
        return f'NOT {col}="{_esc(v, chr(34))}"'
    if dialect == "aql":
        return f"AND NOT \"{column}\" = '{v.replace(chr(39), chr(39) * 2)}'"
    if dialect == "eql":
        return f'and not {column} == "{_esc(v, chr(34))}"'
    if dialect == "esql":
        col = column if re.fullmatch(r"[\w.]+", column) else f"`{column}`"
        return f'| WHERE {col} != "{_esc(v, chr(34))}"'
    if dialect in ("kusto", "elastic_kql"):
        if dialect == "elastic_kql":
            return f'and not {column}: "{_esc(v, chr(34))}"'
        return f'| where {column} != "{_esc(v, chr(34))}"'
    return f'NOT {column} = "{v}"'


def backtest(run: dict, dialect: str, days: int = 30) -> dict:
    """Summarise a live run's rows (artemis.siem.live Connection.run result) for a backtest."""
    cols = [c for c in run.get("columns") or [] if c not in SKIP_COLUMNS]
    rows = run.get("rows") or []
    n = len(rows)
    tcol = _time_column(run.get("columns") or [])
    per_day = Counter()
    if tcol:
        ti = (run.get("columns") or []).index(tcol)
        for r in rows:
            dt = _parse_time(r[ti] if ti < len(r) else None)
            if dt:
                per_day[dt.strftime("%Y-%m-%d")] += 1
    all_cols = run.get("columns") or []
    noisy, exclusions = [], []
    for col in sorted(cols, key=_entity_rank):
        if col == tcol:
            continue
        i = all_cols.index(col)
        vals = Counter(str(r[i]) for r in rows if i < len(r) and r[i] not in (None, "", "-", "null"))
        if not vals or len(vals) == n and n > 3:
            continue  # empty, or unique per row (ids, timestamps): no noise to show
        top = [{"value": v[:300], "count": k, "share": round(k / n, 3)} for v, k in vals.most_common(5)]
        noisy.append({"column": col, "distinct": len(vals), "values": top, "rank": _entity_rank(col)})
        best = top[0]
        # A value on every hit is what the rule itself matches (e.g. its Image filter): excluding it would
        # switch the rule off, so it is not offered.
        if n >= 5 and NOISY_SHARE <= best["share"] < 1 and _entity_rank(col) < len(ENTITY_HINTS) and len(best["value"]) <= 300:
            exclusions.append({"column": col, "value": best["value"], "count": best["count"], "share": best["share"],
                               "clause": exclusion_clause(dialect, col, best["value"])})
    noisy.sort(key=lambda x: (x["rank"], -x["values"][0]["share"]))
    for x in noisy:
        x.pop("rank", None)
    exclusions.sort(key=lambda e: -e["share"])
    span = max(1, days)
    per_day_avg = n / span
    if run.get("truncated"):
        verdict = "noisy"
        summary = (f"At least {n} hits in the last {days} days (the row limit was reached): far too many to alert on. "
                   "Narrow the query before exporting it.")
    elif n == 0:
        verdict = "quiet"
        summary = (f"No hits in the last {days} days. Good for an alert, if the events it reads are collected: "
                   "check the data source before trusting a silent rule.")
    elif per_day_avg > NOISY_PER_DAY:
        verdict = "noisy"
        summary = f"{n} hits in {days} days (about {per_day_avg:.0f} a day): too many to review. Add exclusions."
    elif exclusions:
        verdict = "tune"
        summary = (f"{n} hits in {days} days (about {per_day_avg:.1f} a day); one value makes most of them. Review it "
                   "and exclude it if it is known good.")
    else:
        verdict = "ok"
        summary = f"{n} hits in {days} days (about {per_day_avg:.1f} a day): a workable alert volume."
    return {"count": n, "truncated": bool(run.get("truncated")), "days": days, "per_day_avg": round(per_day_avg, 2),
            "per_day": [{"day": d, "count": per_day[d]} for d in sorted(per_day)], "time_column": tcol or "",
            "noisy": noisy[:8], "exclusions": exclusions[:5], "verdict": verdict, "summary": summary,
            "window_label": run.get("window_label") or f"Last {days} days", "query": run.get("query") or ""}


# ---------------------------------------------------------------------------------------------- rule health

def _rule(name):
    return {"name": name, "fires": 0, "per_day": Counter(), "tp": 0, "fp": 0, "closed": 0, "open": 0,
            "last": "", "top": defaultdict(Counter)}


def _finish(rules: dict, days: int, enabled_names=None) -> list[dict]:
    out = []
    for r in rules.values():
        out.append(assess(r, days))
    for name in enabled_names or []:
        if name not in rules:
            out.append(assess(_rule(name), days))
    out.sort(key=lambda r: ({"noisy": 0, "fp": 1, "tune": 2, "ok": 3, "silent": 4}[r["status"]], -r["fires"]))
    return out


def assess(r: dict, days: int) -> dict:
    fires = r["fires"]
    avg = fires / max(1, days)
    verdicts = r["tp"] + r["fp"]
    fp_rate = r["fp"] / verdicts if verdicts else None
    suggestions = []
    top = []
    for field, counts in r["top"].items():
        if not counts:
            continue
        v, k = counts.most_common(1)[0]
        top.append({"field": field, "value": v, "count": k, "share": round(k / fires, 3) if fires else 0})
        if fires >= 10 and k / fires >= NOISY_SHARE:
            suggestions.append({"kind": "exclude", "text": f"Exclude {field} = {v}: {k} of {fires} alerts "
                                                           f"({100 * k / fires:.0f}%), if it is known good.",
                                "field": field, "value": v})
    if fires == 0:
        status = "silent"
        suggestions.append({"kind": "check", "text": f"It has not fired in {days} days. Check that the events it reads "
                                                     "are still collected, and test it on a known sample."})
    elif avg > NOISY_PER_DAY:
        status = "noisy"
        suggestions.insert(0, {"kind": "tune", "text": f"About {avg:.0f} alerts a day: more than an analyst can review. "
                                                       "Backtest it, add exclusions or raise its threshold."})
    elif fp_rate is not None and verdicts >= 5 and fp_rate >= 0.5:
        status = "fp"
        suggestions.insert(0, {"kind": "tune", "text": f"{r['fp']} of {verdicts} closed alerts were false or benign positives "
                                                       f"({100 * fp_rate:.0f}%). Tune it with the exclusions below."})
    elif suggestions:
        status = "tune"
    else:
        status = "ok"
    return {"name": r["name"], "fires": fires, "per_day_avg": round(avg, 2),
            "per_day": [{"day": d, "count": r["per_day"][d]} for d in sorted(r["per_day"])],
            "tp": r["tp"], "fp": r["fp"], "closed": r["closed"], "open": r["open"],
            "fp_rate": round(fp_rate, 3) if fp_rate is not None else None, "last": r["last"],
            "top": sorted(top, key=lambda t: -t["share"])[:6], "status": status, "suggestions": suggestions[:5]}


_FP = re.compile(r"false[\s_-]*positive|\bfp\b|benign|tuned|not\s*malicious", re.I)
_TP = re.compile(r"true[\s_-]*positive|\btp\b|malicious|confirmed|incident", re.I)


def _verdict(r: dict, text: str, closed: bool):
    if closed:
        r["closed"] += 1
    else:
        r["open"] += 1
    if text and _FP.search(text):
        r["fp"] += 1
    elif text and _TP.search(text):
        r["tp"] += 1


def _hit(r, when: datetime | None):
    r["fires"] += 1
    if when:
        day = when.strftime("%Y-%m-%d")
        r["per_day"][day] += 1
        iso = when.strftime("%Y-%m-%dT%H:%M:%SZ")
        r["last"] = max(r["last"], iso)


def from_splunk(entries: list, days: int, now: datetime | None = None) -> list[dict]:
    """Splunk /services/alerts/fired_alerts/-?output_mode=json entries (one per fired alert)."""
    now = now or datetime.now(timezone.utc)
    rules = {}
    for e in entries or []:
        c = e.get("content") or {}
        name = str(c.get("savedsearch_name") or e.get("name") or "").strip()
        if not name or name == "-":
            continue
        when = _parse_time(c.get("trigger_time") or c.get("trigger_time_rendered"))
        if when and (now - when).days > days:
            continue
        r = rules.setdefault(name, _rule(name))
        _hit(r, when)
        _verdict(r, str(c.get("status") or ""), False)
    return _finish(rules, days)


def from_elastic(aggs: dict, days: int) -> list[dict]:
    """The aggregation answer of an Elastic Security alerts search (see live.Connection.alert_stats)."""
    rules = {}
    for b in ((aggs or {}).get("rules") or {}).get("buckets") or []:
        name = str(b.get("key") or "")
        r = rules.setdefault(name, _rule(name))
        r["fires"] = int(b.get("doc_count") or 0)
        for d in (b.get("per_day") or {}).get("buckets") or []:
            if d.get("doc_count"):
                day = _parse_time(d.get("key"))
                if day:
                    r["per_day"][day.strftime("%Y-%m-%d")] += int(d["doc_count"])
        last = (b.get("last") or {}).get("value_as_string") or ""
        r["last"] = last[:19] + "Z" if last else ""
        for s in (b.get("status") or {}).get("buckets") or []:
            if s.get("key") == "closed":
                r["closed"] += int(s.get("doc_count") or 0)
            else:
                r["open"] += int(s.get("doc_count") or 0)
        for s in (b.get("reason") or {}).get("buckets") or []:
            k = str(s.get("key") or "")
            if _FP.search(k):
                r["fp"] += int(s.get("doc_count") or 0)
            elif _TP.search(k):
                r["tp"] += int(s.get("doc_count") or 0)
        for field in ("host.name", "user.name", "process.executable", "process.parent.executable"):
            agg = b.get(field.replace(".", "_")) or {}
            for v in agg.get("buckets") or []:
                r["top"][field][str(v.get("key"))] += int(v.get("doc_count") or 0)
    return _finish(rules, days)


def from_qradar(offenses: list, rule_names: dict, closing_reasons: dict, days: int,
                now: datetime | None = None) -> list[dict]:
    """QRadar offenses (with their contributing rules) and closing reasons: the rules that raise offenses."""
    now = now or datetime.now(timezone.utc)
    rules = {}
    for o in offenses or []:
        when = _parse_time(o.get("start_time"))
        if when and (now - when).days > days:
            continue
        reason = closing_reasons.get(o.get("closing_reason_id")) or ""
        for ref in o.get("rules") or []:
            name = rule_names.get(ref.get("id")) or f"Rule {ref.get('id')}"
            r = rules.setdefault(name, _rule(name))
            _hit(r, when)
            _verdict(r, reason, str(o.get("status") or "").upper() == "CLOSED")
            src = o.get("offense_source")
            if src:
                r["top"][str(o.get("offense_type_name") or "offense source")][str(src)] += 1
    return _finish(rules, days)


_CSV_RULE = ("rule", "rule name", "rule_name", "alert", "alert name", "detection", "search_name", "savedsearch_name",
             "kibana.alert.rule.name", "name", "title", "signature")
_CSV_TIME = ("time", "timestamp", "@timestamp", "_time", "date", "created", "trigger_time", "first seen", "start_time")
_CSV_VERDICT = ("verdict", "status", "closing reason", "closing_reason", "classification", "disposition", "resolution",
                "kibana.alert.workflow_reason", "determination")
_CSV_ENTITY = ("host", "host.name", "hostname", "computer", "device", "user", "user.name", "username", "account",
               "process", "process.executable", "image", "parent", "source ip", "src", "src_ip")


def from_rows(rows: list[dict], days: int, rule_key: str, time_key: str | None = None,
              verdict_key: str | None = None, status_key: str | None = None, entity_keys=(),
              now: datetime | None = None) -> list[dict]:
    """Alerts as dicts (one per alert): the rule name, and optionally time, verdict, status and entities."""
    now = now or datetime.now(timezone.utc)
    rules = {}
    for i, row in enumerate(rows or []):
        if i >= 200_000:
            break
        name = str(row.get(rule_key) or "").strip()
        if not name:
            continue
        when = _parse_time(row.get(time_key)) if time_key else None
        if when and (now - when).days > days:
            continue
        r = rules.setdefault(name, _rule(name))
        _hit(r, when)
        v = str(row.get(verdict_key) or "") if verdict_key else ""
        st = str(row.get(status_key) or "") if status_key else ""
        closed = bool(re.search(r"closed|resolved|dismiss", st, re.I)) if status_key else \
            bool(re.search(r"closed|resolved|false|true|benign|malicious", v, re.I))
        _verdict(r, v, closed)
        for c in entity_keys:
            val = str(row.get(c) or "").strip()
            if val:
                r["top"][c][val[:300]] += 1
    return _finish(rules, days)


def from_csv(text: str, days: int, now: datetime | None = None) -> list[dict]:
    """An alert export (CSV): one row per alert with a rule name, and optionally time, verdict, host, user..."""
    reader = csv.DictReader(io.StringIO(text or ""))
    if not reader.fieldnames:
        raise ValueError("the file has no header row")
    low = {f.lower().strip(): f for f in reader.fieldnames if f}
    rule_col = next((low[k] for k in _CSV_RULE if k in low), None)
    if rule_col is None:
        raise ValueError("no rule name column (rule, alert, detection, search_name, kibana.alert.rule.name...)")
    time_col = next((low[k] for k in _CSV_TIME if k in low), None)
    verdict_col = next((low[k] for k in _CSV_VERDICT if k in low), None)
    ent_cols = [low[k] for k in _CSV_ENTITY if k in low][:6]
    out = from_rows(list(reader), days, rule_col, time_col, verdict_col, None, ent_cols, now)
    if not out:
        raise ValueError("no alert rows found")
    return out
