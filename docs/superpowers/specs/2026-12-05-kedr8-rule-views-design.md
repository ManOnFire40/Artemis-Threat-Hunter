# Artemis Threat Hunter — KEDR Expert 8.0, Sigma/YARA platform views, sidebar overlap — Design

Date: 2026-12-05
Status: Approved by the user ("Approve", 2026-12-05 15:25 Cairo). Choices marked *(Claude's call)* were made on the user's behalf.
Builds on: `2026-12-02-rules-library-sigma-bulk-design.md` (branch `feat/artemis` at 62d8258).

## 1. Intent

The user (SOC Tier 2 threat hunter) asked for three things:

1. **Support KEDR Expert 8.0 (on-prem).** Today the platform menu lists it as "not supported" with "No queries in this version".
2. **Fix the overlap in the GUI on the KEDR Expert 8.0 tab:** the sidebar summary line ("… · 50 with YARA · 333 with Sigma") runs out of the sidebar and over the technique title.
3. **Sigma and YARA views from the top:** keep YARA and Sigma under each technique for every platform exactly as now, *and* add an option in the top platform menu to view only Sigma or only YARA. (The user rejected tabs inside each technique page.)

## 2. Goals

### 2.1 Sidebar overlap (do first)
- The summary block (`#summary`: counts, "techniques have queries on <platform>", mine/YARA/Sigma extras) never extends beyond the sidebar at any width, zoom or platform label. Long lines wrap; numbers never split mid-number.
- The same guarantee for every sidebar element (search, chips, tactic groups, technique rows) — nothing in the sidebar may paint over the detail pane.
- Regression test (Playwright): for every platform in the menu (including the two new rule views) and at 1366×768@125 %, 1920×1080, 3840×2160 and 1024×768, every descendant of the sidebar has its right edge ≤ the sidebar's right edge, and no sidebar element intersects the detail header.

### 2.2 Sigma and YARA as platform-menu views
- The platform menu gains a third group **Rules** under **SIEM**, with two entries:
  - **Sigma** — badge `SIGMA`, subtitle "<n> techniques with Sigma rules".
  - **YARA** — badge `YARA`, subtitle "<n> techniques with YARA rules".
- Choosing **Sigma**:
  - each technique page shows the technique header, then **only** its Sigma section (same cards, empty states, Add Sigma) — no hunting queries, no YARA section;
  - the sidebar summary reads "<covered> / <total> techniques have Sigma rules" with the extras line (mine Sigma count); the chips become All · Has Sigma · SigmaHQ · Generated · Mine · No Sigma; technique rows show their Sigma rule count;
  - "Copy all" copies every Sigma rule of the technique (YAML documents separated by `---`); "Export hunt sheet" exports the Sigma section only.
- Choosing **YARA**: the same, with only the YARA section; chips All · Has YARA · Curated · YARA Forge · Mine · No YARA; "Copy all" copies all YARA rules of the technique as one ruleset (imports hoisted, helpers once — same builder as downloads).
- Choosing any KATA / KEDR / SIEM platform returns to today's view (queries, then YARA, then Sigma).
- The choice is remembered like the platform choice is today. The Rules library (Techniques | Rules switch) is unchanged.
- The exported (shared) HTML offers the same two entries (read-only).
- *(Claude's call)* The rule views are not query "targets": they don't appear in coverage tables, the hunt editor's platform list, bulk-import platform names, or Sigma conversion strips.

### 2.3 KEDR Expert 8.0 support
- KEDR Expert 8.0 becomes a supported platform in the Kaspersky group with status `docs-only`, like every other target (built from Kaspersky's public documentation; not tested against a live server).
- **Query language** (from the KEDR Expert on-prem 8.0 help, "Manually creating SQL queries", ID 264300): `SELECT * FROM \`events\` WHERE <conditions> ORDER BY Timestamp DESC LIMIT 250`. WHERE supports `AND`, `OR`, `NOT`, `=`, `!=`, `IN`, `LIKE`, `ILIKE`, `match` (RE2), `inSubnet`, `BETWEEN`. String literals in single quotes.
- **Event model** (help section "Event data model", ID 314487, and its per-type pages): one `events` table; `EventType` identifies the event type; per-type fields such as `ProcessCmdline`, `ProcessFileFullname`, `ProcessFileName`, `ParentProcessCmdline`, `HostName`, `ProcessUserName` (Process), and the File / Registry / Connection / DNS / Pipe / WMI / Process Access / Code Injection / Windows Event Log / AMSI Scan / Process Console Input types.
- **Build rules for the implementer (binding):**
  - Every `EventType` value and field name used must be copied from the 8.0 on-prem help pages (cite the page ID in a comment in the target YAML). Where the docs don't state a value, the event kind stays unmapped ("not collected on KEDR Expert 8.0") — no guessing.
  - Case-insensitive matching uses `ILIKE` with `%` wildcards (equals → `ILIKE 'x'`, contains → `ILIKE '%x%'`, starts/ends similarly); literal `%`, `_` and `\` in values are escaped per the docs, or the value is refused with a reason when the docs don't define escaping.
  - Windows Event Log events map `winlog.*` fields to the documented `Win*` fields where they exist.
  - A query that would exceed any documented limit is refused with the reason.
- Every curated detection, SigmaHQ conversion and user hunt gets a KEDR 8.0 card on the same basis as other platforms; coverage is reported honestly in the menu ("<n> techniques with queries").
- README "Version support" and the "Where to find your version" note are updated; NOTICE unchanged.

## 3. Non-goals
- Live validation against a KEDR Expert 8.0 server (docs-only, like every target).
- KUMA correlation rules or KEDR 8.0 IoA/custom-rule export.
- Tabs inside the technique page (rejected by the user).
- Changing the Rules library view.

## 4. Anti-goals
- An invented KEDR 8.0 field or EventType value. Unknown = "not collected" with the reason.
- A rule view that hides the platform's own YARA/Sigma sections from the normal per-platform view.
- Any sidebar element painting over the detail pane.

## 5. Approaches

| | Sigma/YARA from the top | Trade-off |
|---|---|---|
| A | Tabs inside each technique | Rejected by the user |
| B | Separate top-level tabs replacing Techniques/Rules | Duplicates the Rules library |
| **C** | **Two pseudo-platforms in the platform menu (chosen by the user)** | Needs the detail/sidebar renderers to branch on "rule view" |

| | KEDR 8.0 | Trade-off |
|---|---|---|
| **A** | **New SQL dialect + target YAML from the 8.0 docs (chosen)** | Field map must be researched page by page |
| B | Reuse KATA 7 syntax | Wrong: 8.0 changed the model and syntax |

## 6. Design notes
- **Overlap:** `#summary` and its lines get `min-width: 0`, `overflow-wrap: anywhere` on text spans and `white-space: nowrap` on numbers; the sidebar column gets `min-width: 0; overflow: hidden` as the backstop.
- **Rule views:** client-side state `view: "platform" | "sigma" | "yara"` alongside the chosen platform; renderers for summary, chips, technique rows and detail branch on it; payload already carries `sigma_coverage`, `yara_coverage`, per-technique rules — no backend change expected except export/hunt-sheet helpers if needed.
- **KEDR 8.0:** new dialect `kedr8` in `artemis/dialects.py` (render of AST → SQL WHERE with ILIKE/IN/NOT/parentheses), `content/versions/kedr_8_0.yaml` (supported: true, query_template with `{event_filter}` and `{conditions}`, event_types → `EventType` values, field map), plus tests mirroring the SIEM dialect tests (escaping, NOT, OR/AND nesting, refusal reasons, edge whitespace, Unicode).

## 7. Constraints carried forward
textContent-only UI; byte-exact user text; Task 6 scale variables (no new fixed px font sizes); responsive 1366×768@125 % through 4K; honest "not collected"; offline runtime; Api never raises; bat CRLF.

## 8. Order
1. Sidebar overlap. 2. Sigma/YARA platform-menu views. 3. KEDR Expert 8.0.

## 9. Decisions settled after the builder check *(all Claude's calls)*

1. **EventType values and multi-type kinds.** A research task comes first and produces `content/kedr8_reference.yaml`: every 8.0 event type with its exact `EventType` value and field names, each with the help page ID it came from. If the fetched pages are truncated, the builder reads them in parts (offsets) — never guesses. An Artemis event kind may map to a **list** of `EventType` values rendered `EventType IN ('…','…')` (e.g. `file_change` → File Create/Modify/Rename/Delete; `registry` → Registry Create/Modify/Delete/Rename; `pipe` → Pipe Create/Connect; `wmi` → WMI Activity/Consumer Register). KEDR 8.0 uses the SIEM-style target path (`event_filters` + `query_template`). A kind whose values aren't documented is unmapped ("not collected on KEDR Expert 8.0"); no "unverified" filter-less queries.
2. **Escaping.** KEDR Expert 8.0 runs on OSMP/KUMA, whose event store is ClickHouse; treat the SQL as ClickHouse SQL: in single-quoted literals `\` and `'` are escaped with a backslash; in `LIKE`/`ILIKE` patterns `%` and `_` are escaped as `\%` and `\_` (so a Windows path `C:\Windows` is written `C:\\\\Windows` inside an ILIKE pattern). The card shows a caveat: "Escaping follows ClickHouse SQL rules (KEDR Expert 8.0 runs on OSMP/KUMA); check one query in your console." Values are never widened.
3. **Statement shape.** Cards show `SELECT * FROM \`events\` WHERE <event filter> AND (<conditions>)` — no ORDER BY / LIMIT (the console applies its default LIMIT 250 and its own time filter). No condition-count limit is documented, so none is enforced.
4. **Field map policy.** Map a vocabulary field only when the 8.0 field has the same meaning; near matches stay unmapped (e.g. a path that includes a registry value name maps only to `registry.path`).
5. **Rule views and platform state.** `state.version` stays the last real platform for every other consumer (hunt editor, conversion strips, library filters, status pill); the picker button shows "Sigma"/"YARA" while a rule view is active; reload restores the rule view.
6. **Overlap test.** A Python test drives Playwright when it's installed and skips otherwise (dev-only; not a runtime or build dependency).
7. **Copy all order.** Same order as the section (mine, SigmaHQ, generated for Sigma; curated, YARA Forge, mine for YARA).
