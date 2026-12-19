"""Run hunts on the analyst's own platforms, and export them as saved searches / detection rules.

A connection lives for this app session only: the token is held in memory by the HTTP client, is never written to
disk, never logged and never returned to the page. Addresses must be https (http only for localhost), exactly like
Connect SIEM discovery.

Running is read-only: one search with a row cap and a time window. Exporting writes to the platform (a Splunk saved
search or alert, an Elastic Security detection rule); the page asks the analyst to confirm what will be created
before it calls `export`. QRadar has no API that creates a saved search from AQL, so its export is a guided manual
step instead.
"""
import json
import re
import time
import urllib.parse

from artemis.siem.http import Client, ConnectError

LIMIT_DEFAULT = 100
LIMIT_MAX = 1000
MAX_COLUMNS = 60
MAX_CELL = 2000
POLL_SECONDS = 120

PLATFORMS = {
    "splunk": {"label": "Splunk", "token": "Authentication token (Bearer)",
               "url_hint": "https://splunk.example.com:8089 (the management port)",
               "permission": "a role that can search the Windows indexes; to export, also schedule_search"},
    "qradar": {"label": "IBM QRadar", "token": "Authorized service token (SEC)",
               "url_hint": "https://qradar.example.com",
               "permission": "a security profile and user role with Log Activity"},
    "elastic": {"label": "Elastic", "token": "API key (encoded value)",
                "url_hint": "https://elasticsearch.example.com:9200",
                "permission": "read on the index pattern; to export, Security rule privileges in Kibana"},
    "defender": {"label": "Microsoft Defender XDR", "token": "Microsoft Graph access token",
                 "url_hint": "https://graph.microsoft.com", "default_url": "https://graph.microsoft.com",
                 "permission": "ThreatHunting.Read.All (az account get-access-token --resource "
                               "https://graph.microsoft.com)"},
    "sentinel": {"label": "Microsoft Sentinel", "token": "Log Analytics access token",
                 "url_hint": "https://api.loganalytics.azure.com",
                 "default_url": "https://api.loganalytics.azure.com",
                 "permission": "Log Analytics Reader on the workspace (az account get-access-token --resource "
                               "https://api.loganalytics.io)"},
}

WINDOWS = {
    #        label           Splunk  QRadar            Elastic    ISO 8601 (Graph / Log Analytics)
    "1h": ("Last hour", "-1h", "LAST 1 HOURS", "now-1h", "PT1H"),
    "24h": ("Last 24 hours", "-24h", "LAST 24 HOURS", "now-24h", "P1D"),
    "7d": ("Last 7 days", "-7d", "LAST 7 DAYS", "now-7d", "P7D"),
    "30d": ("Last 30 days", "-30d", "LAST 30 DAYS", "now-30d", "P30D"),
}

DEFAULT_PATTERN = "logs-*,winlogbeat-*"
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# Splunk commands that write, send or execute: a hunt never needs them, so Run refuses them.
_SPL_WRITES = re.compile(r"\|\s*(delete|outputlookup|outputcsv|outputtext|collect|tscollect|mcollect|meventcollect|"
                         r"sendemail|sendalert|script|run|dbxoutput|dbxquery)\b", re.I)


# ---------------------------------------------------------------- which platform runs / exports a target

def run_platform(target_id: str, dialect: str | None, environment_platform: str | None = None) -> str | None:
    """The platform that can run this target's queries, or None (copy only)."""
    if dialect == "spl":
        return "splunk"
    if dialect == "aql":
        return "qradar"
    if dialect in ("eql", "esql"):
        return "elastic"
    if dialect == "kusto":
        return "defender" if "defender" in (target_id or "") else "sentinel"
    return None


def export_platform(target_id: str, dialect: str | None) -> str | None:
    """The platform a hunt on this target can be exported to, or None."""
    if dialect == "spl":
        return "splunk"
    if dialect == "aql":
        return "qradar"
    if dialect in ("eql", "esql", "elastic_kql"):
        return "elastic"
    return None


def not_runnable_reason(dialect: str | None) -> str:
    if dialect == "elastic_kql":
        return ("KQL runs in Kibana (Discover or a rule), not through the Elasticsearch API. Pick Elastic EQL or "
                "ES|QL to run hunts from Artemis, or export this one as a detection rule.")
    return "Artemis cannot run this platform's queries yet: copy the query and run it in the console."


# ---------------------------------------------------------------- connection

class Connection:
    """One live connection. Only non-secret settings are exposed by `describe`."""

    def __init__(self, platform: str, options: dict, opener=None):
        if platform not in PLATFORMS:
            raise ConnectError(f"unknown platform {platform!r}")
        o = dict(options or {})
        token = (o.pop("token", "") or "").strip()
        if not token:
            raise ConnectError(f"enter the {PLATFORMS[platform]['token'].lower()}")
        if any(c in token for c in "\r\n"):
            raise ConnectError("the token contains a line break: paste it again on one line")
        self.platform = platform
        self.verify = o.get("verify", True) is not False
        ca_file = o.get("ca_file") or None
        url = (o.get("url") or "").strip() or PLATFORMS[platform].get("default_url", "")
        self.pattern = re.sub(r"\s+", "", o.get("pattern") or "") or DEFAULT_PATTERN
        self.workspace = (o.get("workspace") or "").strip()
        if platform == "sentinel" and not _GUID.fullmatch(self.workspace):
            raise ConnectError("enter the Log Analytics workspace ID (a GUID, on the workspace Overview page)")
        headers = {
            "splunk": {"Authorization": f"Bearer {token}"},
            "qradar": {"SEC": token},
            "elastic": {"Authorization": f"ApiKey {token}"},
            "defender": {"Authorization": f"Bearer {token}"},
            "sentinel": {"Authorization": f"Bearer {token}"},
        }[platform]
        self.client = Client(url, headers, self.verify, ca_file, opener)
        self.kibana = None
        kibana_url = (o.get("kibana_url") or "").strip()
        if platform == "elastic" and kibana_url:
            self.kibana = Client(kibana_url, {"Authorization": f"ApiKey {token}", "kbn-xsrf": "true"},
                                 self.verify, ca_file, opener)
        self.connected_at = time.strftime("%H:%M")

    def describe(self) -> dict:
        d = {"platform": self.platform, "label": PLATFORMS[self.platform]["label"], "url": self.client.base,
             "verify": self.verify, "since": self.connected_at}
        if self.platform == "elastic":
            d["pattern"] = self.pattern
            d["kibana_url"] = self.kibana.base if self.kibana else ""
        if self.platform == "sentinel":
            d["workspace"] = self.workspace
        return d

    def check(self, sleep=time.sleep) -> None:
        """One cheap authenticated call, so a wrong address or token shows up at Connect, not at the first Run."""
        p = self.platform
        if p == "splunk":
            self.client.get_json("/services/server/info", {"output_mode": "json"})
        elif p == "qradar":
            self.client.get_json("/api/ariel/databases")
        elif p == "elastic":
            self.client.get_json("/_security/_authenticate")
        elif p == "defender":
            self._defender("DeviceInfo | take 1", "PT1H")
        else:
            self._sentinel("print ok=1", "PT1H")

    # ------------------------------------------------------------ run

    def run(self, query: str, dialect: str, window: str = "24h", limit: int = LIMIT_DEFAULT,
            sleep=time.sleep) -> dict:
        query = (query or "").strip()
        if not query:
            raise ConnectError("there is no query to run")
        if window not in WINDOWS:
            raise ConnectError("pick a time window")
        try:
            limit = max(1, min(LIMIT_MAX, int(limit)))
        except (TypeError, ValueError):
            limit = LIMIT_DEFAULT
        expected = run_platform("defender" if self.platform == "defender" else "", dialect)
        if expected != self.platform:
            raise ConnectError(f"this query is not for {PLATFORMS[self.platform]['label']}")
        started = time.monotonic()
        w = WINDOWS[window]
        if self.platform == "splunk":
            sent, cols, rows = self._splunk(query, w[1], limit)
        elif self.platform == "qradar":
            sent, cols, rows = self._qradar(query, w[2], limit, sleep)
        elif self.platform == "elastic" and dialect == "eql":
            sent, cols, rows = self._eql(query, w[3], limit)
        elif self.platform == "elastic":
            sent, cols, rows = self._esql(query, w[3], limit)
        elif self.platform == "defender":
            sent = f"{query}\n| take {limit}"
            cols, rows = self._defender(sent, w[4])
        else:
            sent = f"{query}\n| take {limit}"
            cols, rows = self._sentinel(sent, w[4])
        rows = rows[:limit]
        cols, rows, dropped = _tidy(cols, rows)
        return {"platform": self.platform, "label": PLATFORMS[self.platform]["label"], "window": window,
                "window_label": w[0], "limit": limit, "query": sent, "columns": cols, "rows": rows,
                "count": len(rows), "truncated": len(rows) >= limit, "hidden_columns": dropped,
                "elapsed_ms": int((time.monotonic() - started) * 1000)}

    def _splunk(self, query, earliest, limit):
        if _SPL_WRITES.search(query):
            raise ConnectError("this search contains a command that writes or sends data; Run only runs searches")
        search = query if query.startswith("|") or re.match(r"(?i)search\s", query) else "search " + query
        search = f"{search} | head {limit}"
        text = self.client.request("POST", "/services/search/jobs/export", form={
            "search": search, "output_mode": "json", "earliest_time": earliest, "latest_time": "now"})
        rows, order = [], []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            fatal = [m.get("text") for m in obj.get("messages") or [] if isinstance(m, dict)
                     and str(m.get("type", "")).upper() in ("FATAL", "ERROR")]
            if fatal:
                raise ConnectError(f"Splunk: {fatal[0]}")
            if obj.get("preview") or not isinstance(obj.get("result"), dict):
                continue
            res = {k: v for k, v in obj["result"].items() if not k.startswith("_") or k in ("_time", "_raw")}
            for k in res:
                if k not in order:
                    order.append(k)
            rows.append(res)
        return search, order, [[r.get(c) for c in order] for r in rows]

    def _qradar(self, query, last, limit, sleep):
        aql = re.sub(r"\s+(LAST\s+\d+\s+(MINUTES?|HOURS?|DAYS?)|START\s+'[^']*'(\s+STOP\s+'[^']*')?)\s*$", "",
                     query, flags=re.I)
        aql = re.sub(r"\s+LIMIT\s+\d+\s*$", "", aql, flags=re.I)
        aql = f"{aql} LIMIT {limit} {last}"
        started = self.client.request("POST", "/api/ariel/searches", params={"query_expression": aql})
        try:
            search_id = json.loads(started)["search_id"]
        except Exception:
            raise ConnectError("QRadar did not start the search") from None
        sid = urllib.parse.quote(str(search_id), safe="")
        waited = 0.0
        while True:
            status = self.client.get_json(f"/api/ariel/searches/{sid}")
            state = str(status.get("status", "")).upper()
            if state == "COMPLETED":
                break
            if state in ("ERROR", "CANCELED"):
                msgs = [m.get("message") for m in status.get("error_messages") or [] if isinstance(m, dict)]
                raise ConnectError(f"the AQL search ended with {state.lower()}" + (f": {msgs[0]}" if msgs else ""))
            if waited >= POLL_SECONDS:
                raise ConnectError("the AQL search did not finish in time; try a shorter window")
            sleep(2)
            waited += 2
        data = self.client.get_json(f"/api/ariel/searches/{sid}/results")
        rows = data if isinstance(data, list) else (data.get("events") or data.get("flows") or []) \
            if isinstance(data, dict) else []
        order = []
        for r in rows:
            for k in r:
                if k not in order:
                    order.append(k)
        return aql, order, [[r.get(c) for c in order] for r in rows]

    def _eql(self, query, gte, limit):
        body = {"query": query, "size": limit,
                "filter": {"range": {"@timestamp": {"gte": gte}}}}
        data = self.client.post_json("/" + urllib.parse.quote(self.pattern, safe="*,-_.") + "/_eql/search",
                                     {"ignore_unavailable": "true"}, body=body)
        hits = (data or {}).get("hits") or {}
        events = list(hits.get("events") or [])
        for seq in hits.get("sequences") or []:
            events.extend(seq.get("events") or [])
        flat = [_flatten(e.get("_source") or {}) for e in events]
        return query, _elastic_order(flat), [[r.get(c) for c in _elastic_order(flat)] for r in flat]

    def _esql(self, query, gte, limit):
        sent = f"{query}\n| LIMIT {limit}"
        data = self.client.post_json("/_query", body={"query": sent,
                                                      "filter": {"range": {"@timestamp": {"gte": gte}}}})
        cols = [c.get("name") for c in (data or {}).get("columns") or []]
        return sent, cols, [list(v) for v in (data or {}).get("values") or []]

    def _defender(self, query, timespan):
        data = self.client.post_json("/v1.0/security/runHuntingQuery", body={"Query": query, "Timespan": timespan})
        schema = [c.get("Name") or c.get("name") for c in (data or {}).get("schema") or []]
        results = (data or {}).get("results") or []
        if not schema:
            for r in results:
                schema += [k for k in r if k not in schema]
        return schema, [[r.get(c) for c in schema] for r in results]

    def _sentinel(self, query, timespan):
        path = f"/v1/workspaces/{self.workspace}/query"
        data = self.client.post_json(path, body={"query": query, "timespan": timespan})
        if isinstance(data, dict) and data.get("error"):
            err = data["error"]
            raise ConnectError("Log Analytics: " + str(err.get("message") if isinstance(err, dict) else err)[:300])
        tables = (data or {}).get("tables") or []
        if not tables:
            return [], []
        cols = [c.get("name") for c in tables[0].get("columns") or []]
        return cols, [list(r) for r in tables[0].get("rows") or []]

    # ------------------------------------------------------------ rule health (how deployed rules fire)

    def alert_stats(self, days: int = 30) -> dict:
        """How each deployed rule fired over the last `days`, read-only. Returns {"rules": [...], "source": text}
        (artemis.rule_health rows)."""
        from artemis import rule_health as rh
        days = max(1, min(90, int(days)))
        p = self.platform
        if p == "splunk":
            data = self.client.get_json("/services/alerts/fired_alerts/-",
                                        {"output_mode": "json", "count": "5000", "search": f"trigger_time>-{days}d"})
            rules = rh.from_splunk((data or {}).get("entry") or [], days)
            try:  # enabled alerts that never fired are listed as silent
                enabled = [d["name"] for d in self.list_detections() if d.get("enabled")
                           and d.get("kind") in ("alert", "correlation search")]
            except ConnectError:
                enabled = []
            seen = {r["name"] for r in rules}
            rules += [rh.assess(rh._rule(n), days) for n in enabled if n not in seen]
            return {"rules": rules, "source": "Splunk fired alerts"}
        if p == "elastic":
            terms = {f.replace(".", "_"): {"terms": {"field": f, "size": 3}}
                     for f in ("host.name", "user.name", "process.executable", "process.parent.executable")}
            body = {"size": 0, "query": {"range": {"@timestamp": {"gte": f"now-{days}d"}}},
                    "aggs": {"rules": {"terms": {"field": "kibana.alert.rule.name", "size": 500},
                                       "aggs": {"per_day": {"date_histogram": {"field": "@timestamp",
                                                                               "calendar_interval": "1d"}},
                                                "last": {"max": {"field": "@timestamp"}},
                                                "status": {"terms": {"field": "kibana.alert.workflow_status", "size": 5}},
                                                "reason": {"terms": {"field": "kibana.alert.workflow_reason", "size": 5}},
                                                **terms}}}}
            data = self.client.post_json("/.alerts-security.alerts-*/_search", {"ignore_unavailable": "true"}, body=body)
            return {"rules": rh.from_elastic((data or {}).get("aggregations") or {}, days),
                    "source": "Elastic Security alerts"}
        if p == "qradar":
            since = int((time.time() - days * 86400) * 1000)
            offenses = self.client.get_json("/api/siem/offenses", {
                "fields": "id,description,rules,start_time,status,closing_reason_id,offense_source,offense_type",
                "filter": f"start_time > {since}"})
            names = {r.get("id"): r.get("name") for r in self.client.get_json("/api/analytics/rules",
                                                                                {"fields": "id,name"}) or []}
            reasons = {r.get("id"): r.get("text") for r in self.client.get_json(
                "/api/siem/offense_closing_reasons", {"fields": "id,text"}) or []}
            return {"rules": rh.from_qradar(offenses if isinstance(offenses, list) else [], names, reasons, days),
                    "source": "QRadar offenses"}
        if p == "defender":
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - days * 86400))
            data = self.client.get_json("/v1.0/security/alerts_v2", {"$filter": f"createdDateTime ge {since}",
                                                                     "$top": "999"})
            rows = []
            for a in (data or {}).get("value") or []:
                ev = a.get("evidence") or []
                host = next((e.get("deviceDnsName") for e in ev if e.get("deviceDnsName")), "")
                user = next(((e.get("userAccount") or {}).get("accountName") for e in ev if e.get("userAccount")), "")
                rows.append({"rule": a.get("title"), "time": a.get("createdDateTime"), "status": a.get("status"),
                             "verdict": a.get("classification") or "", "host": host, "user": user})
            return {"rules": rh.from_rows(rows, days, "rule", "time", "verdict", "status", ("host", "user")),
                    "source": "Microsoft Defender XDR alerts"}
        cols, rows = self._sentinel(
            f"SecurityAlert | where TimeGenerated > ago({days}d) | project AlertName, TimeGenerated, Status, "
            f"CompromisedEntity | take 50000", f"P{days}D")
        dicts = [dict(zip(cols, r)) for r in rows]
        return {"rules": rh.from_rows(dicts, days, "AlertName", "TimeGenerated", None, "Status", ("CompromisedEntity",)),
                "source": "Microsoft Sentinel alerts"}

    # ------------------------------------------------------------ deployed detections (gap analysis)

    def list_detections(self) -> list[dict]:
        """The detections deployed on this platform, read-only, as artemis.gaps detection dicts."""
        from artemis import gaps
        if self.platform == "splunk":
            data = self.client.get_json("/services/saved/searches", {"output_mode": "json", "count": "0"})
            return gaps.from_splunk_entries((data or {}).get("entry") or [])
        if self.platform == "elastic":
            if self.kibana is None:
                raise ConnectError("add the Kibana address to this connection (detection rules live in Kibana)")
            rules, page = [], 1
            while page <= 50:
                data = self.kibana.get_json("/api/detection_engine/rules/_find",
                                            {"per_page": "500", "page": str(page)})
                batch = (data or {}).get("data") or []
                rules += batch
                if len(batch) < 500 or len(rules) >= int((data or {}).get("total") or 0):
                    break
                page += 1
            return gaps.from_elastic(rules)
        if self.platform == "qradar":
            data = self.client.get_json("/api/analytics/rules", {"fields": "id,name,enabled,type,origin"})
            return gaps.from_qradar(data if isinstance(data, list) else [])
        raise ConnectError(f"Artemis cannot list {PLATFORMS[self.platform]['label']} detections yet: export the "
                           "rules and import the file")

    # ------------------------------------------------------------ export

    def export(self, spec: dict) -> dict:
        """Create the saved search / alert / detection rule described by `spec` (see export_plan)."""
        if spec.get("platform") != self.platform:
            raise ConnectError("the export is for another platform than this connection")
        if self.platform == "splunk":
            return self._export_splunk(spec)
        if self.platform == "elastic":
            return self._export_elastic(spec)
        raise ConnectError(f"{PLATFORMS[self.platform]['label']} has no API to create this; follow the steps shown")

    def _export_splunk(self, spec):
        form = payload(spec)
        data = _json_or_none(self.client.request("POST", "/services/saved/searches", params={"output_mode": "json"},
                                                 form=form))
        entry = ((data or {}).get("entry") or [{}])[0]
        return {"created": spec["kind"], "name": entry.get("name") or spec["name"], "id": entry.get("id") or "",
                "where": "Splunk > Settings > Searches, reports, and alerts"}

    def _export_elastic(self, spec):
        if self.kibana is None:
            raise ConnectError("add the Kibana address to this connection (detection rules are created in Kibana)")
        data = self.kibana.post_json("/api/detection_engine/rules", body=payload(spec))
        return {"created": "rule", "name": (data or {}).get("name") or spec["name"],
                "id": (data or {}).get("id") or "", "rule_id": (data or {}).get("rule_id") or "",
                "where": "Kibana > Security > Rules > Detection rules"}


# ---------------------------------------------------------------- export plans

SEVERITIES = {"low": (21, 2), "medium": (47, 3), "high": (73, 4), "critical": (99, 5)}
SCHEDULES = {"15m": ("Every 15 minutes", "*/15 * * * *", "-20m", "15m", "now-20m"),
             "1h": ("Every hour", "7 * * * *", "-65m", "1h", "now-65m"),
             "24h": ("Every day", "7 3 * * *", "-25h", "24h", "now-25h")}
TACTIC_IDS = {
    "reconnaissance": ("TA0043", "Reconnaissance"), "resource-development": ("TA0042", "Resource Development"),
    "initial-access": ("TA0001", "Initial Access"), "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"), "privilege-escalation": ("TA0004", "Privilege Escalation"),
    "defense-evasion": ("TA0005", "Defense Evasion"), "credential-access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"), "lateral-movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"), "command-and-control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"), "impact": ("TA0040", "Impact"),
}
_NAME_OK = re.compile(r"[^\w .,:()\[\]/#&+-]")


def payload(spec: dict) -> dict:
    """Exactly what export sends: the Splunk saved-search form, or the Elastic rule JSON."""
    if spec["platform"] == "elastic":
        return spec["rule"]
    form = {"name": spec["name"], "search": spec["query"], "description": spec["description"],
            "dispatch.earliest_time": spec["earliest"], "dispatch.latest_time": "now",
            "disabled": "0" if spec["enabled"] else "1"}
    if spec["kind"] == "alert":
        form.update({"is_scheduled": "1", "cron_schedule": spec["cron"], "alert_type": "number of events",
                     "alert_comparator": "greater than", "alert_threshold": "0", "alert.track": "1",
                     "alert.severity": str(spec["splunk_severity"]), "alert.digest_mode": "1"})
    return form


def _clean_name(name: str) -> str:
    name = _NAME_OK.sub("", (name or "").strip())[:100].strip()
    if not name:
        raise ConnectError("give the saved search or rule a name")
    return name


def _attack_ref(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def threat(technique: dict | None) -> list:
    """Elastic's MITRE ATT&CK block: one entry per tactic of the technique."""
    if not technique or not re.fullmatch(r"T\d{4}(\.\d{3})?", str(technique.get("id") or "")):
        return []
    tid = technique["id"]
    parent = tid.split(".")[0]
    tech = {"id": parent, "name": technique.get("parent_name") or technique.get("name") or parent,
            "reference": _attack_ref(parent)}
    if "." in tid:
        tech["subtechnique"] = [{"id": tid, "name": technique.get("name") or tid, "reference": _attack_ref(tid)}]
    out = []
    for t in technique.get("tactics") or []:
        t = str(t).strip().lower().replace(" ", "-")  # "Command and Control" or "command-and-control"
        if t in TACTIC_IDS:
            ta, label = TACTIC_IDS[t]
            out.append({"framework": "MITRE ATT&CK", "tactic": {
                "id": ta, "name": label, "reference": f"https://attack.mitre.org/tactics/{ta}/"},
                "technique": [tech]})
    return out


def export_plan(target_id: str, dialect: str, query: str, options: dict, pattern: str = DEFAULT_PATTERN) -> dict:
    """What will be created, in full, so the page can show it for confirmation before anything is written.
    options: name, description, kind (splunk: search | alert), schedule, severity, enabled, technique."""
    platform = export_platform(target_id, dialect)
    if platform is None:
        raise ConnectError("hunts on this platform cannot be exported yet: copy the query instead")
    o = options or {}
    query = (query or "").strip()
    if not query:
        raise ConnectError("there is no query to export")
    name = _clean_name(o.get("name") or "")
    description = (o.get("description") or "").strip()[:2000] or f"Artemis hunt: {name}"
    schedule = o.get("schedule") if o.get("schedule") in SCHEDULES else "1h"
    severity = o.get("severity") if o.get("severity") in SEVERITIES else "medium"
    enabled = o.get("enabled") is True
    sch = SCHEDULES[schedule]
    technique = o.get("technique") if isinstance(o.get("technique"), dict) else None
    if platform == "splunk":
        if _SPL_WRITES.search(query):
            raise ConnectError("this search contains a command that writes or sends data; Artemis won't save it")
        kind = "alert" if o.get("kind") == "alert" else "search"
        spec = {"platform": "splunk", "kind": kind, "name": name, "description": description, "query": query,
                "earliest": sch[2] if kind == "alert" else "-24h", "cron": sch[1], "enabled": enabled,
                "splunk_severity": SEVERITIES[severity][1]}
        summary = [("Type", "Alert (scheduled saved search)" if kind == "alert" else "Saved search (report)"),
                   ("Name", name), ("App", "your default app (usually Search & Reporting)")]
        if kind == "alert":
            summary += [("Schedule", f"{sch[0]} (cron {sch[1]}), searching {sch[2]} to now"),
                        ("Triggers when", "the search returns any result"), ("Severity", severity.title())]
        summary.append(("State", "Enabled" if enabled else "Disabled (enable it in Splunk after review)"))
        return {"platform": "splunk", "spec": spec, "summary": summary, "manual": False}
    if platform == "elastic":
        rule = {"name": name, "description": description, "risk_score": SEVERITIES[severity][0],
                "severity": severity, "enabled": enabled, "interval": sch[3], "from": sch[4],
                "tags": ["Artemis"] + ([technique["id"]] if technique and technique.get("id") else []),
                "author": ["Artemis"], "license": "", "max_signals": 100}
        if dialect == "esql":
            rule.update(type="esql", language="esql", query=query)
        elif dialect == "eql":
            rule.update(type="eql", language="eql", query=query, index=pattern.split(","))
        else:
            rule.update(type="query", language="kuery", query=query, index=pattern.split(","))
        th = threat(technique)
        if th:
            rule["threat"] = th
        summary = [("Type", {"esql": "ES|QL", "eql": "EQL"}.get(dialect, "Custom query (KQL)") + " detection rule"),
                   ("Name", name), ("Runs", f"{sch[0]}, looking back {sch[4].replace('now-', '')}"),
                   ("Severity", f"{severity.title()} (risk score {SEVERITIES[severity][0]})")]
        if dialect != "esql":
            summary.append(("Index patterns", pattern))
        if th:
            summary.append(("MITRE ATT&CK", ", ".join(f"{t['tactic']['name']} / {technique['id']}" for t in th)))
        summary.append(("State", "Enabled" if enabled else "Disabled (enable it in Kibana after review)"))
        return {"platform": "elastic", "spec": {"platform": "elastic", "name": name, "rule": rule},
                "summary": summary, "manual": False}
    # QRadar: the REST API can list and update saved searches but cannot create one from AQL.
    return {"platform": "qradar", "manual": True, "summary": [("Name", name)], "spec": None, "steps": [
        "Copy the AQL below.",
        "In QRadar, open Log Activity, then Search > Advanced Search.",
        "Paste the AQL and click Search.",
        f"Click Save Criteria, name it \"{name}\", tick Include in my Quick Searches, and save.",
        "To alert on it, create a rule in Offenses > Rules that uses this saved search, or build the rule tests "
        "from the same conditions.",
    ], "query": query}


# ---------------------------------------------------------------- helpers

def _json_or_none(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _flatten(obj, prefix="", out=None, depth=0):
    out = {} if out is None else out
    for k, v in obj.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict) and depth < 6:
            _flatten(v, key + ".", out, depth + 1)
        else:
            out[key] = v
    return out


_ELASTIC_FIRST = ("@timestamp", "host.name", "user.name", "event.code", "event.action", "process.executable",
                  "process.command_line", "process.parent.executable", "file.path", "registry.path",
                  "destination.ip", "destination.port", "dns.question.name")


def _elastic_order(rows):
    keys = {k for r in rows for k in r}
    first = [k for k in _ELASTIC_FIRST if k in keys]
    return first + sorted(keys - set(first))


def _cell(v):
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        v = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    v = str(v)
    return v if len(v) <= MAX_CELL else v[:MAX_CELL] + "…"


def _tidy(cols, rows):
    cols = [str(c) for c in cols]
    dropped = max(0, len(cols) - MAX_COLUMNS)
    cols = cols[:MAX_COLUMNS]
    return cols, [[_cell(v) for v in list(r)[:MAX_COLUMNS]] for r in rows], dropped
