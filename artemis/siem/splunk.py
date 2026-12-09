"""Splunk discovery: one search, run live through the REST API or by the analyst (Export > CSV).

`stats dc(*) AS * by index sourcetype source <event id>` gives one row per source and event id with one column per
field: a non-zero value means the field occurs there. So the CSV alone tells Artemis the indexes, sourcetypes,
sources, the event ids in each and the field names in use."""
import csv
import io

from artemis.siem.http import Client, ConnectError
from artemis.siem.inventory import Inventory, add_row

COUNT_COLUMN = "artemis_events"
DEFAULT_SCOPE = ("(sourcetype=*WinEventLog* OR sourcetype=*sysmon* OR source=*Sysmon* OR source=*PowerShell* "
                 "OR source=*WinEventLog*)")
DEFAULT_WINDOW = "-24h"
SAMPLE_LIMIT = 200000


def discovery_search(scope: str = DEFAULT_SCOPE, code_field: str = "EventCode",
                     limit: int = SAMPLE_LIMIT) -> str:
    scope = (scope or "").strip() or DEFAULT_SCOPE
    code_field = (code_field or "EventCode").strip()
    return (f"search index=* {scope} | head {int(limit)} | fillnull value=\"-\" {code_field} "
            f"| stats count AS {COUNT_COLUMN} dc(*) AS * by index sourcetype source {code_field}")


def _num(v: str) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def parse_csv(text: str, code_field: str = "EventCode") -> Inventory:
    """Parse the discovery search result (CSV as Splunk exports it)."""
    text = text.lstrip("﻿")
    reader = csv.DictReader(io.StringIO(text))
    header = reader.fieldnames or []
    missing = [c for c in ("index", "sourcetype", "source") if c not in header]
    if missing:
        raise ValueError("this is not the Artemis discovery result for Splunk (missing column "
                         f"{', '.join(missing)}). Run the search Artemis shows and export it as CSV")
    if code_field not in header:
        guess = [c for c in ("EventCode", "EventID", "event_id", "signature_id") if c in header]
        code_field = guess[0] if guess else None
    skip = {"index", "sourcetype", "source", COUNT_COLUMN, code_field}
    by_id: dict = {}
    for row in reader:
        idx, st, src = row.get("index") or "", row.get("sourcetype") or "", row.get("source") or ""
        sid = f"{idx}|{st}|{src}"
        present = [c for c in header if c and c not in skip and not c.startswith("_") and _num(row.get(c)) > 0]
        if code_field and (row.get(code_field) or "").strip() not in ("", "-"):
            present.append(code_field)
        count = _num(row.get(COUNT_COLUMN)) or 1
        code = (row.get(code_field) or "").strip() if code_field else None
        add_row(by_id, sid, f"{idx} / {st} / {src}", {"index": idx, "sourcetype": st, "source": src},
                code, count, present)
    sources = sorted(by_id.values(), key=lambda s: -s.count)
    fields = sorted({f for s in sources for f in s.fields})
    inv = Inventory("splunk", sources, fields, {"event_code_field": code_field or "EventCode"})
    if not sources:
        inv.warnings.append("the search returned no rows: widen the time range or the source filter")
    return inv


def discover(url: str, token: str, verify: bool = True, ca_file: str | None = None, scope: str = DEFAULT_SCOPE,
             window: str = DEFAULT_WINDOW, code_field: str = "EventCode", opener=None) -> Inventory:
    """Run the discovery search through the REST API (management port, usually 8089).
    The token needs a role that can search the Windows indexes; nothing is written."""
    if not (token or "").strip():
        raise ConnectError("enter a Splunk authentication token")
    client = Client(url, {"Authorization": f"Bearer {token.strip()}"}, verify, ca_file, opener)
    text = client.request("POST", "/services/search/jobs/export", accept="text/csv", form={
        "search": discovery_search(scope, code_field), "output_mode": "csv",
        "earliest_time": window or DEFAULT_WINDOW, "latest_time": "now"})
    inv = parse_csv(text, code_field)
    inv.meta.update({"url": client.base, "window": window or DEFAULT_WINDOW, "mode": "live"})
    return inv
