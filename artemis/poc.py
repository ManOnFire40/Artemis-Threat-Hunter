"""Customer POC mode: one click builds a demo report tailored to a customer's own fields and detection gaps.

Inputs, all from Artemis itself:
  - the platform, best a Connect SIEM environment saved from the customer's SIEM (its queries use their field names)
  - their detection rules, imported for the Detection gaps analysis (optional)
  - their industry and country (optional), to pick the threat actors that target them
  - attack simulation checks done during the POC (optional)

The report: what Artemis can hunt on their data (by tactic), their gaps with a ready query for each, the threat
actors that target their industry and how much of each one's playbook is huntable, the hunts to run first and the
next steps. PDF (dark, app palette) and Markdown.
"""
from datetime import datetime

from artemis import gaps as gapsmod
from artemis.coverage_history import TACTIC_ORDER

MAX_GAP_QUERIES = 12
MAX_ACTORS = 6


def _tactic_rank(tactics) -> int:
    ranks = [TACTIC_ORDER.index(t) for t in tactics or [] if t in TACTIC_ORDER]
    return min(ranks) if ranks else 99


def build(customer: str, version, catalog: list, coverage: dict, cards_for, gap_detections: list | None,
          actors: list, sector_ids: list, sector_labels: list, country_names: list, actor_matches,
          validated: dict, environment: dict | None = None, neutral: bool = False) -> dict:
    """The report as {"title", "subtitle", "blocks", "summary"} (brief_pdf blocks).
    coverage: CardStore.coverage(version.id); cards_for(tid) -> the platform's cards for a technique;
    actor_matches(actor) -> True when the actor targets the customer's industry or country;
    validated: atomic.status(...) for this platform; environment: a Connect SIEM inventory summary."""
    customer = " ".join((customer or "").split())[:80] or "Customer"
    names = {t["id"]: t.get("name", t["id"]) for t in catalog}
    tactics_of = {t["id"]: t.get("tactics") or ["Other"] for t in catalog}
    huntable = {tid for tid, c in coverage.items() if sum(c.values())}
    platform = "your platform" if neutral else version.label

    # Coverage by tactic
    totals, covered = {}, {}
    for t in catalog:
        for tac in t.get("tactics") or ["Other"]:
            totals[tac] = totals.get(tac, 0) + 1
            if t["id"] in huntable:
                covered[tac] = covered.get(tac, 0) + 1
    tac_rows = [[tac, f"{covered.get(tac, 0)} of {totals[tac]}", f"{covered.get(tac, 0) * 100 // max(1, totals[tac])}%"]
                for tac in [x for x in TACTIC_ORDER if x in totals] + sorted(x for x in totals if x not in TACTIC_ORDER)]

    # Gaps
    gap = None
    if gap_detections:
        gap = gapsmod.analyze(gap_detections, coverage, catalog)
    # Threat actors
    relevant = [a for a in actors if actor_matches(a)] if (sector_ids or country_names) else []
    act_rows = []
    for a in relevant:
        techs = set(a.get("techniques") or [])
        if not techs:
            continue
        hunt = techs & huntable
        act_rows.append((len(hunt) / len(techs), a, hunt, techs))
    act_rows.sort(key=lambda r: (-len(r[3]), r[1].get("name", "")))
    act_rows = act_rows[:MAX_ACTORS]
    actor_techs = set().union(*[r[3] for r in act_rows]) if act_rows else set()

    # The gaps to show first: huntable, no alert; techniques the relevant actors use first, then by tactic.
    if gap:
        gap_rows = [r for r in gap["rows"] if r["category"] == "gap"]
    else:
        gap_rows = [{"id": tid, "name": names.get(tid, tid), "tactics": tactics_of.get(tid, [])} for tid in huntable]
    gap_rows.sort(key=lambda r: (r["id"] not in actor_techs, _tactic_rank(r.get("tactics")), r["id"]))
    picks = []
    for r in gap_rows:
        cards = [c for c in cards_for(r["id"]) if c.get("query")]
        if not cards:
            continue
        best = sorted(cards, key=lambda c: (c.get("source") != "curated", c.get("source") != "mine"))[0]
        picks.append((r, best))
        if len(picks) >= MAX_GAP_QUERIES:
            break

    proven = sorted(t for t, s in (validated or {}).items() if s.get("result") == "caught")
    date = datetime.now().strftime("%d %B %Y")
    blocks = [("tiles", [(len(huntable), f"techniques huntable on {platform}"),
                         (gap["counts"]["gap"] if gap else "n/a", "gaps: huntable, no alert today"),
                         (len(proven), "proven by attack simulation"),
                         (len(act_rows), "threat actors targeting you")])]
    blocks += [("h", "Summary"),
               ("p", f"Artemis can hunt {len(huntable)} ATT&CK techniques on {customer}'s {'platform' if neutral else platform}"
                     + (f", using the field names found in {customer}'s environment" if environment else "") + ". "
                     + (f"Of those, {gap['counts']['gap']} have no detection rule alerting on them today: each one is a "
                        f"hunt that closes a gap. {gap['counts']['covered']} are already covered by a rule. "
                        if gap else "Import the detection rules to see which of them already alert. ")
                     + (f"{len(act_rows)} known threat actors target {', '.join(sector_labels + country_names)}; the "
                        "table below shows how much of each one's playbook can be hunted." if act_rows else ""))]
    if environment:
        blocks += [("h", "Your environment"),
                   ("p", f"Artemis read the environment's data sources and fields ({environment.get('name') or 'saved environment'})."
                         " The queries in this report use those field names.")]
        if environment.get("sources"):
            blocks.append(("table", ["Data", "Where Artemis found it"], environment["sources"][:20], [0.35, 0.65]))
    blocks += [("h", "What can be hunted, by tactic"),
               ("table", ["Tactic", "Techniques huntable", "Share"], tac_rows, [0.5, 0.3, 0.2])]
    if act_rows:
        blocks += [("h", "Threat actors that target you"),
                   ("table", ["Group", "Origin", "Techniques they use", "Huntable here", "Share"],
                    [[a.get("name"), a.get("origin") or "", len(t), len(h), f"{int(f * 100)}%"] for f, a, h, t in act_rows],
                    [0.28, 0.24, 0.18, 0.16, 0.14])]
    if picks:
        blocks += [("h", "Hunts to run first" + (" (detection gaps)" if gap else "")),
                   ("p", "Each is a technique " + ("with no alerting rule today " if gap else "") +
                         ("used by the threat actors above, " if actor_techs else "") +
                         "with a ready query for " + platform + ". Copy it into the console, or run it from Artemis.")]
        for r, c in picks:
            label = f"{r['id']} {names.get(r['id'], r.get('name', ''))}"
            why = []
            if r["id"] in actor_techs:
                why.append("used by " + ", ".join(a.get("name") for _, a, _, t in act_rows if r["id"] in t)[:120])
            if r["id"] in proven:
                why.append("proven by attack simulation")
            blocks += [("p", f"{label}: {c.get('title')}" + (f" ({'; '.join(why)})" if why else "")),
                       ("code", c["query"])]
    if gap and gap.get("unmapped_count"):
        blocks += [("note", f"{gap['unmapped_count']} detection rule(s) have no ATT&CK mapping, so they are not counted.")]
    blocks += [("h", "Next steps"),
               ("bullets", ["Run the hunts above and keep the findings in an Artemis case; export the hunt report.",
                            "Schedule the useful ones to run every night: Artemis lists new hits each morning.",
                            "Prove the hunts catch the technique with the Atomic Red Team tests Artemis links to each one.",
                            "Track coverage month by month (Coverage, Over time) and share the management report.",
                            "Share hunts, rules and cases with the team through a shared folder or Git."])]
    title = f"Threat hunting readiness: {customer}"
    subtitle = f"{'' if neutral else version.label + '  ·  '}{date}  ·  prepared with Artemis Threat Hunter"
    return {"title": title, "subtitle": subtitle, "blocks": blocks,
            "summary": {"huntable": len(huntable), "gaps": gap["counts"]["gap"] if gap else None,
                        "actors": len(act_rows), "queries": len(picks), "proven": len(proven)}}
