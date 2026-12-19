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


def build(technique_ids: list[str], version, store, actor: dict | None = None, max_per_technique: int = 6,
          intel: dict | None = None) -> dict:
    """The hunt plan for `technique_ids` (or the group `actor` = {id, name, aliases, techniques}) on `version`.
    `intel` (from the Intel feed: a CVE, a campaign or an article) adds its indicator sweep and the Sigma rules
    written for its CVEs ahead of the technique hunts, and words the hypothesis for that item."""
    tech_info = {t["id"]: t for t in store.technique_list()}
    ids = list(dict.fromkeys((actor or {}).get("techniques") or technique_ids or []))
    intel = intel or None
    if not intel:
        ids = [t for t in ids if t in tech_info or store.get_cards(version.id, t)]
    else:
        for t, n in (intel.get("names") or {}).items():
            tech_info.setdefault(t, {"id": t, "name": n, "tactics": []})
    if not ids and not (intel and (intel.get("rule_steps") or intel.get("ioc_cards") or intel.get("artifact_cards"))):
        raise ValueError("choose at least one technique" if not intel else
                         "nothing to hunt for: no technique, Sigma rule or indicator was found for this item")
    ids.sort(key=lambda t: (_tactic_rank((tech_info.get(t) or {}).get("tactics")), t))
    if intel:
        max_per_technique = min(max_per_technique, 3)
    steps, kinds, missing = [], {}, []
    done_rules = set()
    if intel:
        for c in intel.get("ioc_cards") or []:
            if c.get("event"):
                kinds.setdefault(c["event"], set()).add("IOC")
            steps.append({"technique_id": "IOC", "technique_name": "Indicators from the source", "tactic": "",
                          "why": f"sweep for the {c.get('ioc_count') or ''} indicators the source gives: a hit is "
                                 "strong evidence".replace("the  ", "the "), "card": c})
        for c in intel.get("artifact_cards") or []:
            if c.get("event"):
                kinds.setdefault(c["event"], set()).add("ART")
            steps.append({"technique_id": "ART", "technique_name": "Artifacts from the analysis", "tactic": "",
                          "why": f"{c.get('ioc_count') or ''} {c.get('artifact_kind') or 'artifacts'} the analysed sample "
                                 "left behind: precise, run right after the indicator sweep".replace("  ", " ").strip(),
                          "card": c})
        cves = ", ".join((intel.get("cves") or [])[:3]) or "this item"
        for tid, c in intel.get("rule_steps") or []:
            done_rules.add(c.get("rule_id"))
            if c.get("event"):
                kinds.setdefault(c["event"], set()).add(tid)
            info = tech_info.get(tid) or {"name": tid, "tactics": []}
            steps.append({"technique_id": tid, "technique_name": info["name"], "tactic": (info["tactics"] or [""])[0],
                          "why": f"Sigma rule written for {cves}: the most precise hunt, run it first", "card": c})
    for tid in ids:
        info = tech_info.get(tid) or {"id": tid, "name": tid, "tactics": []}
        every = store.get_cards(version.id, tid)
        for c in every:  # what the hunts for this technique read, runnable here or not
            if c.get("event"):
                kinds.setdefault(c["event"], set()).add(tid)
        cards = [c for c in every if c.get("query") and not (c.get("rule_id") and c.get("rule_id") in done_rules)]
        cards.sort(key=lambda c: (_SOURCE_RANK.get(c.get("source"), 9),
                                  _LEVEL_RANK.get(str(c.get("level") or "").lower(), 5), len(c["query"])))
        if not cards:
            missing.append({"id": tid, "name": info["name"]})
        for i, c in enumerate(cards[:max_per_technique]):
            why = _why(c, i == 0)
            if intel and (intel.get("how") or {}).get(tid) and i == 0:
                why = f"{intel['how'][tid]}; {why}"
            steps.append({"technique_id": tid, "technique_name": info["name"], "tactic": (info["tactics"] or [""])[0],
                          "why": why, "card": c})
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
    if intel:
        title, statement = _intel_words(intel, names, ids, tactics, seen, version)
    elif actor:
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
    extra = []
    if intel:
        if intel.get("since"):
            extra.append(f"Search from {intel['since']} (when it was published) to now; widen the window if the "
                         "activity may be older.")
        if intel["item"]["kind"] == "cve":
            prod = product_name(intel.get("vendor"), intel.get("product")) or "the affected product"
            kev = intel.get("kev") or {}
            extra.append(f"Find where {prod} runs here and whether it is patched" +
                         (f" (CISA's due date for federal agencies: {kev['due']})" if kev.get("due") else "") +
                         ": an unpatched, exposed instance is where to hunt first.")
    return {
        "title": title, "statement": statement, "actor": actor and {k: actor.get(k) for k in ("id", "name", "aliases")},
        "intel": intel and dict(intel["item"]),
        "platform": {"id": version.id, "label": version.label},
        "techniques": [{"id": t, "name": n, "tactics": (tech_info.get(t) or {}).get("tactics") or []}
                       for t, n in zip(ids, names)],
        "data_sources": data_sources, "steps": steps, "no_query": missing,
        "checks": extra + [
            "Confirm the data sources above are collected for the hosts in scope and the time range.",
            "Run the queries in order; note each result as hits or nothing found.",
            "For each hit, rule out the false positives listed on the query before escalating.",
            "Record the outcome: hypothesis supported, refuted, or inconclusive (data missing).",
        ] + ([f"Data not collected on {version.label}: " + ", ".join(d["label"] for d in not_collected) +
              ". Those hunts cannot see this activity here."] if not_collected else []),
    }


def product_name(vendor: str, product: str) -> str:
    """"Microsoft .NET Framework", not "Microsoft Microsoft .NET Framework"."""
    vendor, product = (vendor or "").replace("_", " ").strip(), (product or "").strip()
    if vendor and (product.lower().startswith(vendor.lower()) or
                   product.lower().split(" ")[:1] == vendor.lower().split(" ")[:1]):
        return product
    return " ".join(x for x in (vendor, product) if x)


def _intel_words(intel, names, ids, tactics, seen, version) -> tuple[str, str]:
    it = intel["item"]
    tech_words = ", ".join(f"{n} ({t})" for n, t in zip(names[:4], ids)) + (" and more" if len(ids) > 4 else "")
    n_rules, n_iocs = len(intel.get("rule_steps") or []), len(intel.get("ioc_cards") or [])
    look = []
    if n_iocs:
        look.append("the indicators the source gives")
    if n_rules:
        look.append("the exploit behaviour its Sigma rules match")
    if tech_words:
        look.append(tech_words)
    if intel.get("artifact_cards"):
        look.insert(1 if n_iocs else 0, "the files, registry keys and pipes the sample created")
    look_for = "; ".join(look) or "the behaviour below"
    if it["kind"] == "malware":
        fam = intel.get("family") or it.get("family") or (it.get("title") or "")[:60]
        actors = intel.get("actors") or []
        title = f"Is {fam} present in our environment?"
        statement = (f"{fam}{' (used by ' + ', '.join(actors[:2]) + ')' if actors else ''} may be running here. "
                     f"If a host is infected, {seen} on {version.label} should show {look_for}"
                     f"{', most likely in kill-chain order: ' + ', '.join(tactics[:4]).lower() if tactics else ''}.")
        return title, statement
    if it["kind"] == "cve":
        cid = it["id"]
        prod = product_name(intel.get("vendor"), intel.get("product"))
        title = f"Has {cid}{' (' + prod + ')' if prod else ''} been exploited in our environment?"
        kev = intel.get("kev") or {}
        statement = (f"{cid}{' in ' + prod if prod else ''} may have been exploited here"
                     f"{' (CISA lists it as exploited in the wild since ' + kev['date_added'] + ')' if kev.get('date_added') else ''}. "
                     f"If an attacker used it, {seen} on {version.label} should show {look_for}"
                     f"{', most likely in kill-chain order: ' + ', '.join(tactics[:4]).lower() if tactics else ''}.")
    else:
        src = it.get("source") or "A report"
        actors = intel.get("actors") or []
        who = (", ".join(actors[:2]) + " " if actors else "")
        title = f"Is the activity in “{(it.get('title') or '')[:90]}” present here?"
        statement = (f"{src} reports {who + 'activity' if who else 'activity'} described in “{(it.get('title') or '')[:120]}”. "
                     f"If it reached our environment, {seen} on {version.label} should show {look_for}.")
    return title, statement


def markdown(plan: dict) -> str:
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    src = plan.get("intel") or {}
    out = [f"# Hunt plan: {plan['title']}", "", f"Platform: {plan['platform']['label']} · built {when}", ""]
    if src and src.get("kind") == "malware":
        out += [f"From the Malware tab: {src.get('title') or src.get('id')}" +
                (f" ({src['url']})" if src.get("url") else ""), ""]
    elif src:
        out += [f"From the Intel feed: {src.get('title') or src.get('id')}" +
                (f" ({src['url']})" if src.get("url") else ""), ""]
    out += [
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
