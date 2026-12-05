# Artemis Threat Hunter — SIEM targets and full ATT&CK catalog — Design

Date: 2026-12-02
Status: Approved by user, 2026-12-02
Builds on: `docs/2026-12-01-ttp-to-kaspersky-queries-design.md` (Artemis v0.1, KATA hunting queries)

## 1. Intent

Analysts don't only hunt in Kaspersky EDR. They also hunt in their SIEMs. Artemis should give the same
technique → query experience for **QRadar (AQL)**, **Splunk (SPL)** and **Elastic** in three languages: **KQL** (Kibana Query Language), **EQL** (Event Query
Language) and **ES|QL**, and cover **every ATT&CK technique** rather than 30. That way an analyst can open any
technique, on any platform, and either get queries or learn why there are none.

## 2. Goals

1. Three new targets in the Platform dropdown, beside the KATA versions:
   - **QRadar SIEM (AQL)**
   - **Splunk SIEM (SPL)**
   - **Elastic SIEM (KQL)**
   - **Elastic SIEM (EQL)**
   - **Elastic SIEM (ES|QL)**
   The three Elastic targets share one ECS field map and differ only in dialect. The dropdown is grouped: "Kaspersky EDR" (KATA 7.1 … KEDR 8.0) and "SIEM" (QRadar, Splunk, Elastic).
2. **Full catalog**: the technique list shows every current ATT&CK Enterprise technique and
   sub-technique (not deprecated or revoked), grouped by tactic. Each technique shows one of:
   - curated queries;
   - auto-converted Sigma queries;
   - or a clear reason there are none on the selected platform: "No queries yet", "Not collected
     by <platform>" (for example a cloud technique on KATA), or "Attacker-side only: CTI pivots"
     for the few steps that leave no trace in the defender's logs (see 7.10).
3. **Bundled Sigma (hybrid approach, chosen by the user)**: the build downloads the latest SigmaHQ
   Windows rules and pre-converts them into a bundle shipped inside the exe. The cards are labelled
   `auto`. The existing "Import Sigma folder" button still works on top of the bundle.
4. **Curated core grows from 30 to about 100** of the most-hunted Windows techniques, in batches.
5. The catalog and Sigma data are refreshed on every rebuild, because `build_windows.bat` downloads
   them.

## 3. Non-goals

- Microsoft Kusto (Sentinel or Defender XDR). "KQL" here means Elastic's Kibana Query Language.
  Kusto could be added later as another target.
- EQL sequences and joins (`sequence by …`): single-event EQL queries only. Splunk tstats or
  data-model queries, and QRadar rules or building blocks.
- Running queries against the SIEMs (copy and paste only, as today).

## 4. Anti-goals

These are failures even if everything else works:

- Emitting a query that silently fails, or matches nothing, on the chosen target. This applies to
  SIEMs exactly as it does to KATA: if a target can't express a detection, the card says why.
- Pretending coverage: a technique with no queries must say so, never show an empty pane.
- Bundled Sigma cards not labelled `auto`.
- A startup so slow, or a payload so large, that the app feels broken. With 600+ techniques and
  about 2,000 bundled rules this is a real risk.

## 5. Constraints and assumptions

### Data sources (my calls; the user named the SIEMs but not their log sources)

Each target's field map assumes one common data source. Field maps are YAML data and can be
overridden beside the exe (see 7.6), so a SOC with different parsing fixes the map without code
changes.

| Target | Assumed data | Event-kind filter |
|---|---|---|
| Splunk (SPL) | Sysmon through the Splunk Add-on for Sysmon, `sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`, Sysmon-native field names (`Image`, `CommandLine`, `ParentImage`, `TargetFilename`, `TargetObject`, `Details`, `DestinationIp`, `QueryName`, `SourceImage`, `TargetImage`, `GrantedAccess`, `PipeName`) | `EventCode=` (1 process, 3 network, 8 remote thread, 10 process access, 11 file create, 12/13/14 registry, 17/18 pipe, 19/20/21 WMI, 22 DNS) |
| Elastic (KQL) | Elastic Agent (Windows and Sysmon integrations) or Winlogbeat, ECS fields (`process.executable`, `process.name`, `process.command_line`, `process.parent.executable`, `process.parent.command_line`, `file.path`, `file.name`, `registry.path`, `registry.value`, `registry.data.strings`, `destination.ip`, `destination.port`, `dns.question.name`, `user.name`, `host.name`) | `event.category` and `event.type` (for example `event.category : "process" and event.type : "start"`); `event.code` for Sysmon-only kinds (10 process access, 8 remote thread, 17/18 pipe, 19–21 WMI) |
| QRadar (AQL) | Sysmon through WinCollect, parsed by the Microsoft Windows Security Event Log DSM, using its custom properties (for example `"Process CommandLine"`, `"Process Path"`, `"Parent Process Path"`, `"Process Name"`, plus `"EventID"`). Exact property names must be researched; every QRadar mapping not confirmed by IBM docs or the content pack ships as `docs-only` | `"EventID" = '<n>'`, plus `LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'` |

- Every new target ships `status: docs-only`, the same as KATA.
- The build environment here has no network. The ATT&CK catalog and Sigma rules are downloaded by
  `build_windows.bat` on the user's PC. The repository includes a small committed fallback (a catalog
  snapshot of curated technique IDs only, and no Sigma), so tests and offline builds still work and
  the app says when the full data wasn't bundled.

### Query shapes (pinned; to be confirmed against vendor docs in the plan's research step)

| Target | Full query skeleton | contains / startswith / endswith | Negation | Quote and escape rules |
|---|---|---|---|---|
| SPL | `index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 <conditions> \| table _time host User Image CommandLine ParentImage` | `Field="*v*"` / `"v*"` / `"*v"` | `NOT Field="…"` | Values in double quotes; `\` → `\\`, `"` → `\"`. Matching is case-insensitive. `AND` is implicit (write it explicitly). `OR` and parentheses are supported |
| Elastic KQL | `<event filter> and <conditions>` | `field : *v*` / `v*` / `*v` (unquoted, special characters escaped) | `not field : …` | In unquoted values, escape `\ ( ) : < > " * { }` and whitespace with `\`. Exact match uses a quoted `field : "v"` |
| AQL | `SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS "Time", LOGSOURCENAME(logsourceid) AS "Log Source", username, <projected fields> FROM events WHERE <logsource filter> AND <conditions> LAST 7 DAYS` | `"Prop" ILIKE '%v%'` / `'v%'` / `'%v'` | `NOT ("Prop" ILIKE …)` | Values in single quotes; `'` → `''`. `%` and `_` are LIKE wildcards: `_` over-matches by one character, which is acceptable. A literal `%` → unavailable "value contains %" unless an escape mechanism is confirmed |

| Elastic EQL | `<category> where <event filter> and <conditions>`, where category is `process`, `file`, `registry`, `network` or `any` (for Sysmon-only kinds, which use `event.code`) | `field : "*v*"` / `"v*"` / `"*v"`. The `:` operator is a case-insensitive wildcard match, so no case caveat is needed. Exact match is `field : "v"` | `not field : …` | Double-quoted strings; `\` → `\\`, `"` → `\"` |
| Elastic ES&#124;QL | `FROM logs-* \| WHERE <event filter> AND <conditions> \| KEEP @timestamp, host.name, user.name, <projected fields> \| LIMIT 1000` | `TO_LOWER(field) LIKE "*v*"` / `"v*"` / `"*v"`, with the value lowercased so the match is case-insensitive. Exact match is `TO_LOWER(field) == "v"` | `NOT (…)` | Double-quoted strings; `\` and `"` escaped; within `LIKE`, `\` also escapes `*` and `?`, so a literal backslash needs double escaping. The exact escaping is confirmed in the research task. If it can't be confirmed, a value with a backslash in a LIKE pattern → unavailable "backslash in ES&#124;QL LIKE unverified" |

Only KATA keeps the 25-condition limit. The SIEMs have none.

## 6. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Hand-write detections for every huntable technique | Highest quality; very slow coverage |
| B | Bundle SigmaHQ only | Broad coverage at once, current at each rebuild; uneven quality |
| **C** | **Hybrid (chosen by the user)**: full ATT&CK catalog, plus bundled Sigma, plus a curated core grown to about 100 | Breadth now, quality where it matters, honest status for every technique |

## 7. Design

### 7.1 Targets generalize versions

- `VersionSpec` becomes the general target spec. The YAML schema stays and gains:
  - `group: kaspersky | siem`;
  - `dialect: kata7 | kata_legacy | spl | elastic_kql | aql`;
  - `event_filters` (per event kind: the condition, or conditions, that select that kind; replaces
    `event_types` for the SIEMs while KATA keeps `event_types → EventType`);
  - `query_template` (the wrapper skeleton above, with `{conditions}` and `{event_filter}`
    placeholders; KATA has none);
  - `field_overrides` keyed by event kind (needed because, for example, `process.image` on a
    process_access event is `SourceImage` in Sysmon).
- New files: `content/versions/splunk_sysmon.yaml`, `elastic_kql.yaml`, `elastic_eql.yaml`,
  `elastic_esql.yaml`, `qradar_wincollect.yaml`. Labels: "Splunk SIEM (SPL)", "Elastic SIEM (KQL)",
  "Elastic SIEM (EQL)", "Elastic SIEM (ES|QL)", "QRadar SIEM (AQL)". The three Elastic files share one
  ECS field map (for example through an `inherits: elastic_ecs` key, or a shared `elastic_ecs_fields.yaml`;
  the builder chooses), so a SOC fixes Elastic fields in one place.

### 7.2 Vocabulary change: `actor.image`

- Add the generic field `actor.image`: the process performing a file, registry, network, DNS or pipe
  action.
- Mappings: Splunk `Image`, Elastic `process.executable`, QRadar `"Process Path"` (if confirmed).
  KATA doesn't map it, because its `FileFullName` collides; on KATA it shows "not collected".
- The Sigma taxonomy maps `Image` on non-process categories to `actor.image`. This replaces ruling R8's
  "skip": those rules now work on the SIEMs and show "not collected" on KATA.

### 7.3 Dialect renderers

- `render_spl`, `render_elastic_kql`, `render_eql`, `render_esql` and `render_aql` join `DIALECTS`. They reuse `_render`, the
  shared AST walk, with per-dialect leaf functions and joiners. Negation renders natively (`NOT` /
  `not`), but the AST is still normalized first, for consistency and so the condition count stays
  correct.
- After rendering, the compiler wraps the result in the target's `query_template`. Placing the
  event-kind filter is the template's job; for KATA, the existing EventType prefix stays.

### 7.4 ATT&CK catalog

- `python -m artemis --build-catalog <enterprise-attack.json> content/attack_catalog.json` extracts,
  for each technique: `id`, `name`, `tactics` (one or more), `platforms`, `is_subtechnique`,
  `parent_id`. Deprecated and revoked techniques are dropped.
- `build_windows.bat` downloads
  `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json`
  before packaging. If the download fails it keeps the committed fallback and prints a warning.
- Payload: techniques come from the catalog, joined with curated and Sigma detections by id. A
  technique in several tactics appears under each tactic in the UI. Each technique carries a
  `coverage` value: `curated | auto | none`, plus `none_reason`.

### 7.5 Bundled Sigma

- `python -m artemis --build-sigma-bundle <sigma rules dir> content/sigma_bundle.json` runs the
  existing importer over `rules/windows` and serializes the converted detections, with each AST as
  JSON. It writes a skip report next to it (`sigma_bundle_skipped.json`).
- `build_windows.bat` downloads the SigmaHQ repository zip (master), extracts `rules/windows`, and
  builds the bundle. If that fails it builds without Sigma and warns.
- At startup the bundle is loaded with JSON (fast) and merged like an import, with `source: auto`.

### 7.6 Performance and payload

- The desktop app no longer pre-computes every card. The payload holds targets, the catalog, coverage
  per technique and errors. Cards are fetched on demand through `api.get_cards(target_id,
  technique_id)`, and the UI caches them.
- The exported HTML (`--export-html`) pre-computes cards for curated detections only, by default, to
  keep the file small. `--export-html --with-sigma` includes the bundle. The UI uses the precomputed
  cards when there is no API.
- Startup target: under 3 seconds on a normal laptop with the full bundle. A test measures payload
  construction.

### 7.7 Override folder (extended)

- Beside the exe, `content\versions\*.yaml` now overrides target files by id, as well as
  `content\techniques\`. A SOC can fix its QRadar property names, or mark a target `verified`, without
  rebuilding.

### 7.8 UI changes

- The Platform dropdown is grouped with `<optgroup>`: "Kaspersky EDR" and "SIEM".
- Technique list:
  - about 600 entries in collapsible tactic groups;
  - each row shows a coverage dot (curated = blue, auto = amber, none = grey);
  - a filter bar: All / Has queries / Curated / No queries;
  - each tactic header shows "covered / total".
  - Search works as today.
- A technique with no queries shows its `none_reason` and the ATT&CK link text (`attack.mitre.org/techniques/T…`,
  shown as plain text, since the app is offline).
- Query cards are unchanged. The Sigma `auto` pill also shows the Sigma rule `level`, for example
  "auto · high".
- The hunt sheet gains the target name and the full wrapped query.

### 7.9 Curated expansion to about 100

- About 70 more Windows techniques, chosen for hunt value: the ones most common in intrusion and
  threat reports, across all post-compromise tactics. The plan lists the exact ids, in batches of
  about 10 to 15.
- The existing authoring rules apply, plus one new rule: use `actor.image` (never `process.image`)
  for the acting process on non-process events.
- Each new technique must render on KATA 7.1 and on all three SIEMs, or show a correct "not
  collected".

### 7.10 All data domains (user's choice: queries beyond Windows endpoints)

Artemis hunts every ATT&CK technique wherever the SIEM holds the data. This is several
sub-projects, built and shipped in this order. Each phase gets its own plan, and each is usable
on its own:

| Phase | Domain | Data assumed per SIEM (overridable) | Sigma folders | KATA |
|---|---|---|---|---|
| A | Windows endpoints, plus SIEM targets, full catalog and bundled Sigma (sections 7.1–7.9) | as in section 5 | `rules/windows`, `rules-threat-hunting/windows`, `rules-emerging-threats` | yes |
| B | Linux and macOS endpoints | Splunk: auditd (`linux:audit`) and Sysmon for Linux. Elastic: Elastic Defend and Auditbeat, ECS. QRadar: Linux OS DSM. macOS: Elastic only; Splunk and QRadar macOS show "not collected" until a source is configured | `rules/linux`, `rules/macos` | Linux process, file and network events through the KATA Linux agent where the criteria exist; otherwise "not collected" |
| C | Cloud and identity | AWS CloudTrail, Azure Activity and Entra ID sign-in and audit logs, Microsoft 365 unified audit, Google Cloud audit, Okta. Splunk add-ons' field names; Elastic integrations (`aws.cloudtrail.*`, `azure.*`, `o365.*`, `gcp.*`, `okta.*`); QRadar DSMs for each service | `rules/cloud/**` | not collected |
| D | Network and perimeter, including Reconnaissance (for example T1595 scanning, T1598/T1566 phishing) | Firewall, proxy, DNS, email gateway and IDS logs: Splunk CIM-style field names, Elastic ECS (`source.*`, `destination.*`, `url.*`, `http.*`, `email.*`), QRadar normalized fields (`sourceip`, `destinationip`, `destinationport`, `"URL"`) | `rules/network/**`, `rules/web/**` | not collected |

- The vocabulary grows per phase with ECS-style generic names (for example `cloud.provider`,
  `event.action`, `source.ip`, `url.full`, `http.user_agent`, `email.from`). Each target's field map
  gains one section per domain, and each domain has its own event filters (for example Splunk
  `sourcetype="aws:cloudtrail"`).
- Curated content for phases B–D: about 10–15 high-value techniques per domain (for example
  T1098 account manipulation in Entra ID, T1078.004 cloud accounts, T1053.003 cron, T1543.002
  systemd, T1595 scanning), on top of the bundled Sigma rules.
- **Attacker-side steps.** Some techniques happen only on the attacker's side, for example T1583
  acquire infrastructure, T1587 develop capabilities, and T1585 establish accounts. No defender log
  sees them. Instead of an empty pane, they get a short "CTI pivots" card: what to look for in your
  own logs that follows from them (for example newly registered or lookalike domains in DNS and proxy
  logs), written as a query where the domain's data allows it, otherwise as guidance. These are
  labelled `guidance`, never presented as detections.
- Each phase ships its new targets' domain maps as `docs-only`.

## 8. Decided by the user

- Hybrid approach C.
- Queries for every data domain, not just Windows: Linux and macOS, cloud and identity, network and perimeter (2026-12-02).
- Platforms: KATA versions, QRadar AQL, Splunk SPL, Elastic KQL, EQL and ES|QL.
- Targets: QRadar SIEM (AQL), Splunk SIEM (SPL), Elastic SIEM in KQL, EQL and ES|QL.
- Every ATT&CK technique is visible, not just 30.
- Still hunting queries only, still delivered as the executable.

## 9. My calls, open to correction

- "KQL" means Elastic's Kibana Query Language, with ECS fields.
- Assumed data sources: Sysmon through the Splunk add-on, Elastic Agent or Winlogbeat ECS, and Sysmon
  through WinCollect with the Windows DSM in QRadar. All are overridable per SOC.
- Enterprise catalog. Every data domain is hunted (user's choice, 2026-12-02), in the phase order in 7.10.
- Curated core of about 100, not every technique.
- SPL starts with `index=*`, with a README note to narrow it to your Sysmon index. AQL defaults to
  `LAST 7 DAYS`.
- Cards are loaded on demand in the desktop app. The exported HTML has curated cards only, unless
  `--with-sigma` is given.
- The build downloads MITRE and SigmaHQ data from GitHub at build time, with offline fallbacks.

## 9a. Resolved after the builder review (my calls)

1. **Research.** The shell has no network, but the build can still read vendor docs pages (the same
   way the KATA syntax was confirmed). The plan starts with a research task that gates the renderer
   work. Anything still unconfirmed ships `docs-only`, and the card carries a target-specific caveat
   note (for example "QRadar property name unverified: check your DSM").
2. **Case sensitivity.**
   - SPL and AQL `ILIKE` are case-insensitive.
   - EQL `:` is case-insensitive, and ES|QL uses `TO_LOWER`, so neither needs a caveat.
   - Elastic KQL is case-sensitive on `keyword` and `wildcard` fields. Every Elastic card gets the
     note "Elastic KQL matches case-sensitively. Values use typical Windows casing; widen with
     variants if your data differs."
   - Curated authoring for new techniques writes executable names in their usual on-disk case.
3. **Sigma taxonomy stays one shared, conservative map.** The KATA-motivated restrictions stay
   (`contains_only`, `value_rejects`). The only exception is the process-actor rule, which now maps
   to `actor.image` instead of skipping. A per-target taxonomy is a later improvement.
4. **Event kinds on the SIEMs.** `winlog` maps to the Windows event log in general:
   - Splunk `source="XmlWinEventLog:*"` plus `EventCode`;
   - Elastic `winlog.event_id`;
   - QRadar `"EventID"`.
   `script_scan` maps to PowerShell 4104 script block text:
   - Splunk `sourcetype` PowerShell/Operational and `ScriptBlockText`;
   - Elastic `powershell.file.script_block_text`;
   - QRadar: unverified, shows "not collected" until confirmed.
   `console_input` is KATA-only, so it shows "not collected" on the SIEMs.
5. **Coverage is per target.** The payload carries, for each target and technique, the count of
   available curated and auto cards. The coverage dot, the filter bar and the tactic counts follow the
   selected platform, so a technique never shows a coloured dot over an empty pane. This is computed
   once at startup, which is an acceptable cost (about 20,000 renders).
6. **Sigma bundle scope.**
   - Rules come from `rules/windows`, `rules-threat-hunting/windows` and `rules-emerging-threats/**`
     (Windows logsource only).
   - Rules with status `deprecated` or `unsupported` are dropped. `experimental`, `test` and `stable`
     are kept, and the status is shown on the auto pill.
   - Tactic-only tags are ignored.
   - A technique id that isn't in the catalog is attached to its parent technique if that exists;
     otherwise the rule is skipped and reported.
7. **SigmaHQ licence (DRL 1.1): give credit.** Auto cards show the rule's author and id. An About
   panel and a NOTICE file credit SigmaHQ and MITRE ATT&CK.
8. **Existing content.** No sweep is needed. `process.image` on process_access and injection events
   means the source process. On the SIEMs that maps through `field_overrides` (Sysmon `SourceImage`,
   ECS `process.executable`). `actor.image` is used only for file, registry, network, DNS and pipe
   actions in new content. The two existing detections that needed it were already rewritten.

## 10. Risks

- QRadar property names vary by DSM version and by local custom properties: highest uncertainty, so
  QRadar ships `docs-only`, and override files are the remedy.
- SigmaHQ's master branch can change shape. The build pins nothing. If the importer finds unexpected
  structure it skips those rules and reports it.
- Sigma rules with Sysmon `Hashes`, `IntegrityLevel`, `Company`/`Description` and similar fields stay
  unmapped and are skipped. The vocabulary can grow later.
