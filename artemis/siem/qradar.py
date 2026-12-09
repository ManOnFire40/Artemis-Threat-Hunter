"""QRadar discovery: the event property names (GET /api/ariel/databases/events) and an AQL count of events per
log source type and event id. Live, both come from the REST API (an authorized service token, SEC header);
offline, the analyst saves the property list from the API page and exports the AQL result as CSV."""
import csv
import io
import json
import time

from artemis.siem.http import Client, ConnectError
from artemis.siem.inventory import Inventory, add_row

DEFAULT_SCOPE = ("LOGSOURCETYPENAME(devicetype) ILIKE '%windows%' OR LOGSOURCETYPENAME(devicetype) ILIKE '%sysmon%'")
DEFAULT_WINDOW = "LAST 24 HOURS"
CODE_FIELDS = ("Event ID", "EventID", "Event Id", "EventCode")
POLL_SECONDS = 180


def _quote(name: str) -> str:
    return '"' + name.replace('"', '') + '"'


def discovery_aql(code_field: str | None = "Event ID", scope: str = DEFAULT_SCOPE,
                  window: str = DEFAULT_WINDOW) -> str:
    scope = (scope or "").strip() or DEFAULT_SCOPE
    window = (window or "").strip() or DEFAULT_WINDOW
    if code_field:
        return (f'SELECT LOGSOURCETYPENAME(devicetype) AS "Log Source Type", {_quote(code_field)} AS "Event Code", '
                f'COUNT(*) AS "Events" FROM events WHERE {scope} GROUP BY devicetype, {_quote(code_field)} {window}')
    return (f'SELECT LOGSOURCETYPENAME(devicetype) AS "Log Source Type", COUNT(*) AS "Events" FROM events '
            f'WHERE {scope} GROUP BY devicetype {window}')


def parse_columns(text_or_data) -> Inventory:
    """The event property names: GET /api/ariel/databases/events JSON, or a plain list (one name per line)."""
    data = text_or_data
    if isinstance(data, str):
        s = data.strip().lstrip("﻿")
        try:
            data = json.loads(s)
        except ValueError:
            names = [ln.strip().strip('"') for ln in s.splitlines() if ln.strip()]
            if names and names[0].lower() in ("name", "property", "property name"):
                names = names[1:]
            return Inventory("qradar", [], sorted(set(names)))
    cols = data.get("columns") if isinstance(data, dict) else data
    if not isinstance(cols, list):
        raise ValueError("not a QRadar property list (expected the JSON of GET /api/ariel/databases/events)")
    names = sorted({str(c["name"]) for c in cols if isinstance(c, dict) and c.get("name")})
    return Inventory("qradar", [], names)


def _pick(row: dict, *keys):
    low = {str(k).strip().lower(): v for k, v in row.items()}
    for k in keys:
        if k in low:
            return low[k]
    return None


def _num(v) -> int:
    try:
        return int(float(str(v).replace(",", "")))
    except (TypeError, ValueError):
        return 0


def parse_counts(rows: list) -> Inventory:
    """Rows of the discovery AQL (from the API, or from the exported CSV)."""
    by_id: dict = {}
    for row in rows:
        lst = _pick(row, "log source type", "logsourcetypename(devicetype)", "log_source_type")
        if lst in (None, ""):
            continue
        lst = str(lst)
        code = _pick(row, "event code", "event id", "eventid", "eventcode")
        count = _num(_pick(row, "events", "count", "event count", "count(*)")) or 1
        add_row(by_id, lst, lst, {"log_source_type": lst}, None if code is None else str(code).strip(), count)
    if not by_id:
        raise ValueError("no log source types in this result. Run the AQL Artemis shows and export it as CSV")
    return Inventory("qradar", sorted(by_id.values(), key=lambda s: -s.count), [])


def parse_text(text: str) -> Inventory:
    """Detect and parse one offline file: the property list (JSON/text) or the AQL result (CSV/JSON)."""
    s = text.strip().lstrip("﻿")
    try:
        data = json.loads(s)
    except ValueError:
        data = None
    if isinstance(data, dict) and "columns" in data:
        return parse_columns(data)
    if isinstance(data, dict) and isinstance(data.get("events"), list):
        return parse_counts(data["events"])
    if isinstance(data, list) and data and isinstance(data[0], dict) and "name" in data[0]:
        return parse_columns(data)
    first = s.splitlines()[0].lower() if s else ""
    if "log source type" in first:
        return parse_counts(list(csv.DictReader(io.StringIO(s))))
    return parse_columns(s)


def pick_code_field(names) -> str | None:
    low = {n.lower(): n for n in names}
    for c in CODE_FIELDS:
        if c.lower() in low:
            return low[c.lower()]
    return None


def discover(url: str, token: str, verify: bool = True, ca_file: str | None = None, scope: str = DEFAULT_SCOPE,
             window: str = DEFAULT_WINDOW, opener=None, sleep=time.sleep) -> Inventory:
    """Read the property list, then run one AQL search and read its results. Needs a service token whose
    user role can search events (Log Activity); nothing is changed."""
    if not (token or "").strip():
        raise ConnectError("enter a QRadar authorized service token")
    client = Client(url, {"SEC": token.strip()}, verify, ca_file, opener)
    inv = parse_columns(client.get_json("/api/ariel/databases/events"))
    code_field = pick_code_field(inv.fields)
    if code_field is None:
        inv.warnings.append("no Event ID property found: kinds cannot be told apart by event id")
    search = client.request("POST", "/api/ariel/searches", params={
        "query_expression": discovery_aql(code_field, scope, window)})
    try:
        search_id = json.loads(search)["search_id"]
    except Exception:
        raise ConnectError("QRadar did not start the search") from None
    waited = 0.0
    while True:
        status = client.get_json(f"/api/ariel/searches/{search_id}")
        state = str(status.get("status", "")).upper()
        if state == "COMPLETED":
            break
        if state in ("ERROR", "CANCELED"):
            raise ConnectError(f"the AQL search ended with {state.lower()}")
        if waited >= POLL_SECONDS:
            raise ConnectError("the AQL search did not finish in time; try a shorter window or use the offline import")
        sleep(2)
        waited += 2
    data = client.get_json(f"/api/ariel/searches/{search_id}/results")
    # Ariel answers {"events": [...]} for the events database; accept a bare row list too.
    rows = data if isinstance(data, list) else (data.get("events") or []) if isinstance(data, dict) else []
    counts = parse_counts(rows) if rows else Inventory("qradar", [], [], warnings=[
        "the AQL search returned no Windows events: widen the time window or the filter"])
    inv = inv.merge(counts)
    inv.meta.update({"url": client.base, "window": window or DEFAULT_WINDOW, "mode": "live",
                     "event_code_field": code_field or ""})
    return inv
