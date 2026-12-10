"""Hunt hypothesis builder: from a technique (or several) or an ATT&CK threat group to a guided hunt plan.

The plan holds a hypothesis statement, the data sources the hunt needs (and whether the chosen platform collects
them), and the platform's hunt queries in the order to run them: by kill-chain stage, then the queries most
likely to be precise first (curated and your own, then Sigma by level).
"""
from datetime import datetime, timezone

TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Command and Control", "Exfiltration", "Impact"]

KINDS = {
    "process_start": ("Process creation", "Sysmon Event ID 1, Security 4688, or the EDR's process events"),
    "file_change": ("File creation and changes", "Sysmon Event ID 11, or the EDR's file events"),
    "registry": ("Registry changes", "Sysmon Event IDs 12-14, or the EDR's registry events"),
    "network": ("Network connections", "Sysmon Event ID 3, firewall or the EDR's network events"),
    "dns": ("DNS queries", "Sysmon Event ID 22, DNS server logs or the EDR's DNS events"),
    "winlog": ("Windows event logs", "Security, System and other Windows channels"),
    "process_access": ("Process access", "Sysmon Event ID 10 (e.g. handles to lsass.exe)"),
    "injection": ("Remote thread creation", "Sysmon Event ID 8"),
    "wmi": ("WMI event subscriptions", "Sysmon Event IDs 19-21"),
    "pipe": ("Named pipes", "Sysmon Event IDs 17-18"),
    "console_input": ("Console input", "EDR console / command telemetry"),
    "script_scan": ("PowerShell script blocks", "PowerShell Operational 4104 (script block logging)"),
}
_SOURCE_RANK = {"curated": 0, "mine": 1, "auto": 2, "ioc": 3}
_LEVEL_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _tactic_rank(tactics) -> int:
    ranks = [TACTIC_ORDER.index(t) for t in tactics or [] if t in TACTIC_ORDER]
    return min(ranks) if ranks else len(TACTIC_ORDER)


def collects(version, kind) -> bool:
    """Whether the target has a mapping for the event kind (it can query that data)."""
    if kind is None:
        return True
    filters = getattr(version, "event_filters", None) or {}
    if getattr(version, "query_template", None):
        return filters.get(kind) is not None
    return (getattr(version, "event_types", None) or {}).get(kind) is not None


def _why(card, first_of_technique) -> str:
    src = card.get("source")
    if src == "curated":
        why = "curated for Artemis: written for this behaviour, run it first"
    elif src == "mine":
        why = "your own hunt"
    elif src == "auto":
        lvl = str(card.get("level") or "").lower()
        why = f"SigmaHQ rule, level {lvl}" if lvl else "SigmaHQ rule"
    else:
        why = src or ""
    return why if first_of_technique else why + "; widens the hunt"


def build(technique_ids: list[str], version, store, actor: dict | None = None, max_per_technique: int = 6) -> dict:
    """The hunt plan for `technique_ids` (or the group `actor` = {id, name, aliases, techniques}) on `version`."""
    tech_info = {t["id"]: t for t in store.technique_list()}
    ids = list(dict.fromkeys((actor or {}).get("techniques") or technique_ids or []))
    ids = [t for t in ids if t in tech_info or store.get_cards(version.id, t)]
    if not ids:
        raise ValueError("choose at least one technique")
    ids.sort(key=lambda t: (_tactic_rank((tech_info.get(t) or {}).get("tactics")), t))
    steps, kinds, missing = [], {}, []
    for tid in ids:
        info = tech_info.get(tid) or {"id": tid, "name": tid, "tactics": []}
        every = store.get_cards(version.id, tid)
        for c in every:  # what the hunts for this technique read, runnable here or not
            if c.get("event"):
                kinds.setdefault(c["event"], set()).add(tid)
        cards = [c for c in every if c.get("query")]
        cards.sort(key=lambda c: (_SOURCE_RANK.get(c.get("source"), 9),
                                  _LEVEL_RANK.get(str(c.get("level") or "").lower(), 5), len(c["query"])))
        if not cards:
            missing.append({"id": tid, "name": info["name"]})
        for i, c in enumerate(cards[:max_per_technique]):
            steps.append({"technique_id": tid, "technique_name": info["name"], "tactic": (info["tactics"] or [""])[0],
                          "why": _why(c, i == 0), "card": c})
        if len(cards) > max_per_technique:
            steps[-1]["more"] = len(cards) - max_per_technique
    for i, s in enumerate(steps, 1):
        s["order"] = i
    data_sources = [{"kind": k, "label": KINDS.get(k, (k, ""))[0], "where": KINDS.get(k, (k, ""))[1],
                     "collected": collects(version, k), "techniques": sorted(v)}
                    for k, v in sorted(kinds.items(), key=lambda kv: -len(kv[1]))]
    names = [(tech_info.get(t) or {}).get("name", t) for t in ids]
    tactics = []
    for t in ids:
        for x in (tech_info.get(t) or {}).get("tactics") or []:
            if x not in tactics:
                tactics.append(x)
    labels = [d["label"].lower() for d in data_sources if d["collected"]]
    seen = (", ".join(labels[:-1]) + " and " + labels[-1]) if len(labels) > 1 else (labels[0] if labels else
                                                                                    "the collected telemetry")
    if actor:
        aka = [a for a in actor.get("aliases") or [] if a != actor.get("name")][:3]
        title = f"Is {actor['name']} active in our environment?"
        statement = (f"{actor['name']}{' (' + ', '.join(aka) + ')' if aka else ''} is known to use {len(ids)} "
                     f"ATT&CK techniques that we can look for on {version.label}. If the group is active here, "
                     f"{seen} should show the behaviour these hunts match, most likely in kill-chain order: "
                     f"{', '.join(tactics[:4]).lower() or 'from initial access onwards'}.")
    elif len(ids) == 1:
        tid = ids[0]
        title = f"Is {names[0]} ({tid}) being used in our environment?"
        statement = (f"An adversary may be using {names[0]} ({tid})"
                     f"{' for ' + tactics[0].lower() if tactics else ''} on our Windows hosts. If so, {seen} on "
                     f"{version.label} should contain activity that the queries below match and that our normal "
                     "administration does not explain.")
    else:
        title = f"Are {len(ids)} related techniques being used in our environment?"
        statement = (f"An adversary may be chaining {', '.join(f'{n} ({t})' for n, t in zip(names[:4], ids))}"
                     f"{' and more' if len(ids) > 4 else ''}. If so, {seen} on {version.label} should show it.")
    not_collected = [d for d in data_sources if not d["collected"]]
    return {
        "title": title, "statement": statement, "actor": actor and {k: actor.get(k) for k in ("id", "name", "aliases")},
        "platform": {"id": version.id, "label": version.label},
        "techniques": [{"id": t, "name": n, "tactics": (tech_info.get(t) or {}).get("tactics") or []}
                       for t, n in zip(ids, names)],
        "data_sources": data_sources, "steps": steps, "no_query": missing,
        "checks": [
            "Confirm the data sources above are collected for the hosts in scope and the time range.",
            "Run the queries in order; note each result as hits or nothing found.",
            "For each hit, rule out the false positives listed on the query before escalating.",
            "Record the outcome: hypothesis supported, refuted, or inconclusive (data missing).",
        ] + ([f"Data not collected on {version.label}: " + ", ".join(d["label"] for d in not_collected) +
              ". Those hunts cannot see this activity here."] if not_collected else []),
    }


def markdown(plan: dict) -> str:
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [f"# Hunt plan: {plan['title']}", "", f"Platform: {plan['platform']['label']} · built {when}", "",
           "## Hypothesis", "", plan["statement"], "", "## Data sources", "",
           "| Data | Where it comes from | Collected | Techniques |", "|---|---|---|---|"]
    for d in plan["data_sources"]:
        out.append(f"| {d['label']} | {d['where']} | {'yes' if d['collected'] else '**no**'} | "
                   f"{', '.join(d['techniques'])} |")
    out += ["", "## How to run it", ""] + [f"{i}. {c}" for i, c in enumerate(plan["checks"], 1)]
    out += ["", "## Queries, in order", ""]
    for s in plan["steps"]:
        c = s["card"]
        out += [f"### {s['order']}. {s['technique_id']} {s['technique_name']}: {c['title']}", "",
                f"*Why here:* {s['why']}", ""]
        if c.get("description"):
            out += [c["description"].strip(), ""]
        out += ["```", c["query"], "```", ""]
        if c.get("false_positives"):
            out += ["False positives: " + "; ".join(c["false_positives"]), ""]
    if plan["no_query"]:
        out += ["## Techniques without a query on this platform", ""]
        out += [f"- {t['id']} {t['name']}" for t in plan["no_query"]]
    out += ["", "## Outcome", "", "- [ ] Supported   - [ ] Refuted   - [ ] Inconclusive", "", "Notes:", ""]
    return "\n".join(out)
