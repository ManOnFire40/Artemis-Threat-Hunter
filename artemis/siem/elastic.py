"""Elastic discovery: the field names that hold data (_field_caps) and a count of events per dataset/module and
event.code (one _search with aggregations, size 0). Live through the Elasticsearch API with an API key; offline
the analyst runs the same two requests in Kibana Dev Tools and imports the responses."""
import json
import urllib.parse

from artemis.siem.http import Client, ConnectError
from artemis.siem.inventory import Inventory, add_row

DEFAULT_PATTERN = "logs-*,winlogbeat-*"
DEFAULT_WINDOW = "now-24h"
GROUP_FIELDS = ("event.dataset", "event.module")


def agg_body(window: str = DEFAULT_WINDOW) -> dict:
    sub = {"code": {"terms": {"field": "event.code", "size": 500, "missing": "(none)"}}}
    return {"size": 0, "track_total_hits": False,
            "query": {"range": {"@timestamp": {"gte": window or DEFAULT_WINDOW}}},
            "aggs": {f: {"terms": {"field": f, "size": 200, "missing": "(none)"}, "aggs": sub} for f in GROUP_FIELDS}}


def _path(pattern: str) -> str:
    return "/" + urllib.parse.quote((pattern or DEFAULT_PATTERN).replace(" ", ""), safe="*,-_.")


def dev_tools(pattern: str = DEFAULT_PATTERN, window: str = DEFAULT_WINDOW) -> list[str]:
    """The two Kibana Dev Tools requests of the offline import."""
    p = (pattern or DEFAULT_PATTERN).replace(" ", "")
    return [f"GET {p}/_field_caps?fields=*&include_empty_fields=false&ignore_unavailable=true",
            f"GET {p}/_search?ignore_unavailable=true\n{json.dumps(agg_body(window), indent=2)}"]


def parse_field_caps(data: dict) -> Inventory:
    fields = data.get("fields")
    if not isinstance(fields, dict):
        raise ValueError("not a _field_caps response")
    names = []
    for name, types in fields.items():
        if name.startswith("_") or not isinstance(types, dict):
            continue
        if set(types) <= {"object", "nested"}:  # parents of other fields, not queryable values
            continue
        names.append(name)
    return Inventory("elastic", [], sorted(names))


def parse_aggs(data: dict) -> Inventory:
    aggs = data.get("aggregations")
    if not isinstance(aggs, dict):
        raise ValueError("not the Artemis _search response (no aggregations)")
    by_id: dict = {}
    for field in GROUP_FIELDS:
        for b in (aggs.get(field) or {}).get("buckets") or []:
            value = str(b.get("key"))
            if value == "(none)":
                continue  # the event ids without a dataset/module still count under the other grouping
            sid = f"{field}:{value}"
            codes = (b.get("code") or {}).get("buckets") or []
            if not codes:
                add_row(by_id, sid, f"{field}: {value}", {"field": field, "value": value}, None,
                        int(b.get("doc_count") or 0))
            for c in codes:
                add_row(by_id, sid, f"{field}: {value}", {"field": field, "value": value}, str(c.get("key")),
                        int(c.get("doc_count") or 0))
    inv = Inventory("elastic", sorted(by_id.values(), key=lambda s: -s.count), [])
    if not by_id:
        inv.warnings.append("no events with event.dataset or event.module in the window")
    return inv


def parse_text(text: str) -> Inventory:
    """One pasted/saved Dev Tools response: field caps or the aggregation search."""
    s = text.strip().lstrip("﻿")
    # Dev Tools may show a status line or a '# GET ...' comment before the JSON.
    start = s.find("{")
    try:
        data = json.loads(s[start:]) if start >= 0 else None
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise ValueError("not an Elasticsearch JSON response")
    if "fields" in data:
        return parse_field_caps(data)
    if "aggregations" in data:
        return parse_aggs(data)
    if "error" in data:
        raise ValueError(f"the response is an error: {str(data['error'])[:200]}")
    raise ValueError("not one of the two Artemis requests (_field_caps or the _search with aggregations)")


def discover(url: str, token: str, verify: bool = True, ca_file: str | None = None,
             pattern: str = DEFAULT_PATTERN, window: str = DEFAULT_WINDOW, opener=None) -> Inventory:
    """Needs an API key with `read` and `view_index_metadata` on the pattern; nothing is written."""
    token = (token or "").strip()
    if not token:
        raise ConnectError("enter an Elasticsearch API key (the encoded value)")
    client = Client(url, {"Authorization": f"ApiKey {token}"}, verify, ca_file, opener)
    path = _path(pattern)
    try:
        caps = client.get_json(path + "/_field_caps", {"fields": "*", "include_empty_fields": "false",
                                                      "ignore_unavailable": "true"})
    except ConnectError as e:
        if "HTTP 400" not in str(e):
            raise
        caps = client.get_json(path + "/_field_caps", {"fields": "*", "ignore_unavailable": "true"})  # before 8.13
    inv = parse_field_caps(caps)
    inv = inv.merge(parse_aggs(client.post_json(path + "/_search", {"ignore_unavailable": "true"},
                                                body=agg_body(window))))
    inv.meta.update({"url": client.base, "index_pattern": (pattern or DEFAULT_PATTERN).replace(" ", ""),
                     "window": window or DEFAULT_WINDOW, "mode": "live"})
    return inv
