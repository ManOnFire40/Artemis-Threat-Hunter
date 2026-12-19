<p align="center">
  <img src="artemis/ui/artemis.png" alt="Artemis Threat Hunter logo" width="128" height="128">
</p>

<h1 align="center">Artemis Threat Hunter</h1>

<p align="center">
  <b>ATT&amp;CK technique in, hunting query out.</b><br>
  Kaspersky KATA/KEDR · QRadar · Splunk · Elastic · Sentinel · Defender XDR · CrowdStrike · Cortex XDR · SentinelOne · Sigma · YARA
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/platform-Windows-0078D6.svg" alt="Windows">
  <img src="https://img.shields.io/badge/python-3.10--3.13-3776AB.svg" alt="Python 3.10 to 3.13">
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK-red.svg" alt="MITRE ATT&amp;CK">
</p>

Turns MITRE ATT&CK techniques into hunting queries for Kaspersky EDR (KATA) and
for the SIEMs QRadar (AQL), Splunk (SPL), Elastic (KQL, EQL and ES|QL) and
Microsoft Sentinel (KQL), and for the EDR/XDR platforms CrowdStrike Falcon (CQL),
Palo Alto Cortex XDR (XQL), SentinelOne Singularity (S1QL) and Microsoft Defender
XDR (KQL). Pick a technique and a platform; Artemis shows ready-to-paste queries
in the right dialect, with notes on false positives and what is not available.
Copy them, or run them on your own SIEM/EDR and see the hits inside Artemis.

## Video walkthrough

<p align="center">
  <a href="https://youtu.be/XqqJIdp1LIk"><img src="artemis/ui/docs/video-walkthrough.jpg" alt="Artemis Threat Hunter video walkthrough on YouTube" width="640"></a>
</p>

A 16-minute narrated video, with subtitles, shows every feature used in the real app, in 24 chapters
(Home, Hunt, Detect, Intel, Investigate, the AI assistant, team sharing and settings):
**[watch it on YouTube](https://youtu.be/XqqJIdp1LIk)**. It is also linked from the in-app Docs tab
(Getting started > Video walkthrough) and from the documentation PDF.

## What's new

- **Malware tab.** The **Malware** tab (Intel, `g w`) imports sandbox and
  analysis reports (CAPE/Cuckoo, VirusTotal, Hybrid Analysis, ANY.RUN, Joe
  Sandbox, Triage, STIX 2.1, or a write-up's text), reads public malware research
  with **Refresh** (14 feeds, like News), and pulls MalwareBazaar/ThreatFox with
  an abuse.ch key and Group-IB malware profiles and C2 servers when connected.
  Each report gives hashes, techniques, IOCs and artifacts, a hunt plan (IOC
  sweep plus file, registry and pipe hunts) and a PDF or Markdown report.
- **Static malware analysis, no AI needed.** **Analyze a file (static)...** on
  any file: PE imports, sections, imphash, signature and .NET; ELF and Mach-O;
  Office macros, template injection and DDE; RTF, PDF, LNK; scripts with encoded
  PowerShell decoded; HTML smuggling; ZIP contents. **Password-protected
  archive...** opens a ZIP (classic or AES, password "infected" by default), 7z or
  RAR (with 7-Zip) in memory and analyzes every file inside. A 0-100 score and verdict.
  **Analyze with AI** is an optional upgrade that explains the findings; the
  file itself is never sent.
- **Hunt playbooks.** The **Playbooks** tab (Hunt, `g p`) chains hunts into one
  guided flow: Ransomware precursors, Credential theft, Web shell, Living off
  the land, Persistence sweep, Cloud account takeover, or your own. Record each
  stage's outcome and save the run as a report.
- **Detection drift alerts.** Warns when a log source or field your hunts depend
  on stops or drops, against the environment's Connect SIEM baseline, and names
  the hunts and scheduled hunts that depend on it.
- **Read-only dashboard for managers.** Coverage, gaps with D3FEND mitigations,
  cases, scheduled hits and data source health as one HTML file or a private
  link (this computer or the local network).
- **Offline bundle for air-gapped SOCs.** Sigma, YARA Forge, Intel, malware
  reports and threat actors packed into one hashed (optionally signed) zip, and
  applied on a machine with no internet.
- **Analyst roles and audit log.** Admin, Lead, Analyst and Viewer roles (shared
  through the team folder), and a hash-chained audit log of every change with
  CSV export.
- **MITRE D3FEND mitigations** next to each detection gap (Coverage > Detection
  gaps) and in the gap report. `--build-d3fend-index TTL OUT` rebuilds the map.
- **Header fits laptops.** From about 1000 to 1700 px the header tightens step
  by step and stays on one row.
- **Scheduled hunts and a morning summary.** **Schedule** next to Copy runs a
  query every night on a connected platform (read-only). The **Scheduled** tab
  (Hunt, `g s`) lists only the hits that are new since you last looked; save
  them to a case, or export the summary. `python -m artemis --run-scheduled`
  runs them from Task Scheduler or cron with `ARTEMIS_<PLATFORM>_URL/_TOKEN`.
- **Attack simulation.** The **Attack simulation** tab (Detect, `g x`) or
  **Simulate** on a card lists the Atomic Red Team tests for a technique. Run
  one in a lab, then **Check my hunt**: Artemis runs the hunt over the time
  since the test and records caught or missed. Proven techniques show in
  Coverage, reports and detection-as-code files.
- **Linux, macOS and cloud hunts.** 24 new techniques and more detections for
  Linux and macOS endpoints, AWS CloudTrail, Entra ID sign-in and audit logs and
  Okta, written for each platform that holds that data. Convert reads them back
  (pick **Endpoint OS**).
- **Coverage over time.** Coverage > **Over time**: a heatmap per tactic, month
  by month, and a management report (PDF, Markdown or CSV).
- **Team sharing.** Share cases, hunts, rules and campaigns through a shared
  folder or a Git working copy, with conflicts to decide and a change history
  (`HISTORY.jsonl`).
- **Detection-as-code.** Export rules to a Git repository: one YAML file per
  detection, a checker and GitHub Actions / GitLab CI pipelines.
- **IOC enrichment (optional).** **Enrich** on the IOCs tab asks VirusTotal,
  AbuseIPDB and Shodan (your keys); private addresses are never sent.
- **Customer POC report.** One click from a customer's platform (or mapped SIEM
  fields), sector and country to a tailored readiness report, with a neutral
  wording option.

- **A simpler layout.** Artemis opens on **Home** ("What do you want to do?")
  with a card for each common task and your setup at a glance. The 13 tabs are
  grouped into five sections (**Home, Hunt, Detect, Intel, Investigate**), and
  each section shows only its own tabs. **Find** (Ctrl+K) finds any feature by
  name, **Ask AI** has its own button, and Docs open from the **?** button. All
  `g` shortcuts still work.
- **More optional AI help, with an environment safeguard.** **Explain** any
  query, **Plan it with AI** from a hunt question, **Draft report with AI** on a
  case, **Read a threat report with AI** (PDF, link or text), **Fix with AI** when
  Convert or Sigma lint reports an error, and **Ask AI about your coverage, cases
  and intel**. **Let AI see my environment** is off by default: while it is off,
  no SIEM or EDR logs, hits, case evidence or connection details are ever sent.
  **Triage hits with AI** and **Suggest tuning with AI** need it turned on.
- **Group-IB in the Intel feed and News.** With a Group-IB TI licence, threat
  reports become campaigns, open threats (`hi/open_threats`) appear in the News
  tab with their IOCs, and new vulnerabilities (`osi/vulnerability`) add CVEs
  with exploit status.
- **Optional AI assistant.** Pick Claude, ChatGPT, Gemini, Grok or a local
  model (Ollama, LM Studio) in **Settings > AI assistant (optional)** to draft a
  Sigma rule from a CVE, a news article or IOCs (**Draft rule with AI**), and to
  write a threat briefing from the Intel feed. You see what will be sent first;
  keys stay in memory for the session (or come from `ARTEMIS_*_API_KEY`
  environment variables) and are never saved. Everything else works without AI.
- **Rule quality, backtest and rule health.** A 0-100 quality score from fixed
  checks with suggested fixes; **Backtest first (30 days)** before you export a
  rule, with hits per day and exclusions to review; and **Monitor deployed
  rules** shows how often each rule fires, its false-positive rate and
  exclusions, from a live connection or a CSV of alerts.
- **My industry and My region** filters in the Intel and News tabs, from the
  industries, regions and countries you set in My environment.
- **Black and red theme** in **Settings > Appearance**, and more space between
  the title and the buttons in the Intel tab.
- **Daily threat intel: Intel and News tabs.** Artemis keeps itself up to date
  with new CVEs (CVE List, NVD), exploited vulnerabilities (CISA KEV with EPSS),
  MITRE ATT&CK campaigns, and security news from RSS feeds (plus OTX, MISP and
  Group-IB with a key). The **Intel** tab (`g f`) ranks every item for your
  environment (the products you run and the actors you watch) and maps it to
  ATT&CK techniques; **Build hunt plan** turns a CVE, campaign or article into a
  hunt plan with queries, each with **Copy**. The **News** tab (`g n`) is a
  reader for the articles, with **Build hunt plan** and **View source** on each.
  Refresh on start, from **Settings > Threat intel feeds**, or daily with
  `python -m artemis --intel-refresh`; offline import and an
  `.artemis-intel.gz` pack cover air-gapped networks, and the intel digest
  saves the top items as PDF or Markdown. API keys stay in memory for the
  session (or come from `ARTEMIS_*` environment variables) and are never saved.
- **Convert between platforms.** The **Convert** tab (`g v`) takes a query
  written for any of the 17 platforms (every KATA version, KEDR, the SIEMs and
  the EDRs) and writes it for every other one, each with **Copy**. Artemis reads
  the query into its neutral form through the platforms' field maps; what it
  can't convert exactly (wildcards in the middle of a value, case-sensitive
  matches, regexes, unmapped fields, aggregating stages) is refused with the
  line and column, so a converted query never matches more than yours.
- **Rule library for each platform.** The **Rule library** tab (`g l`) keeps
  your own queries per platform next to the built-in ones: search, add, edit,
  import (rule library `.json` or plain query files), export, and convert a
  rule, or all of yours, to another platform and save it there.
- **Run hunts on your SIEM/EDR.** Next to **Copy**, query cards on Splunk,
  QRadar, Elastic (EQL, ES|QL), Defender XDR and Sentinel get **Run**: pick a time
  range and a row limit and the hits show in a table. Connect from
  **Settings > SIEM and EDR connections > Run and export hunts on live platforms** or the first time you press Run. Connections
  last for the session only: the token stays in memory, is never saved, logged
  or shown again, and only https addresses are accepted (http for localhost).
  Splunk searches that would write or send data are refused.
- **Export hunts as detections.** **Export...** creates a Splunk saved search or
  alert, or an Elastic Security detection rule (EQL, ES|QL or KQL) with the
  technique's ATT&CK mapping. Artemis shows exactly what will be created and
  writes nothing until you press **Create**; exports start disabled unless you
  choose otherwise. QRadar's API cannot create a saved search from AQL, so its
  export is a short guided step with the AQL to copy.
- **Microsoft Defender XDR and Microsoft Sentinel.** Two new KQL targets:
  Defender advanced hunting (`Device*` tables) in the `EDR / XDR` group and
  Sentinel's ASIM parsers (`_Im_ProcessCreate`, `_Im_NetworkSession`, ...) in the
  `SIEM` group. Curated hunts, Sigma rules and "Build once" hunts convert to both.
- **IOC hunting.** The **IOCs** tab (`g i`) takes pasted hashes, IPs, domains
  and URLs (defanged forms are refanged) and builds hunting queries for every
  platform, split into batches that fit each platform's limits.
- **Hunt campaigns.** The **Campaigns** tab (`g c`) groups techniques by threat
  actor (load an ATT&CK group) or report (paste it; technique ids are picked
  up), tracks a status and note per technique and exports a hunt sheet.
- **ATT&CK coverage.** The **Coverage** tab (`g m`) shows the ATT&CK matrix
  shaded by the queries each technique has on the current platform (for a
  connected SIEM, only what it collects), compares all platforms, and saves an
  ATT&CK Navigator layer.
- **Sigma checks.** **Settings > Sigma and YARA rules > Test a Sigma rule on sample logs...** lints a rule and tests it
  on sample logs: Windows event XML, JSON / JSON lines and `.evtx` files (read
  with `wevtutil` on Windows), evaluated by Artemis with the Sigma modifiers.
- **Sigma sync.** **Settings > Sigma and YARA rules > Update Sigma rules from SigmaHQ or Git...** pulls the latest SigmaHQ
  Windows rules or your own GitHub / GitLab repository, `.zip` link or folder,
  and shows what is new, changed or removed before installing anything.
- **Detection gap analysis.** **Coverage > Detection gaps** lays the detections
  you already run (read from a connected Splunk, Elastic or QRadar, or imported:
  `savedsearches.conf`, Elastic rule exports, Sentinel analytics exports, Sigma,
  or any list of technique ids) over what Artemis can hunt, and shows the
  techniques that are huntable but not alerted on. **Gap report** saves it as
  Markdown.
- **Hunt plan.** The **Hunt plan** tab (`g h`) takes techniques or an ATT&CK
  group and writes a testable hypothesis, the data sources each technique needs
  (and whether the platform collects them) and the queries in tactic order,
  each with Copy. Save it as Markdown or track it as a campaign.
- **Cases, evidence and hunt reports.** **Save to case...** in a Run result keeps
  the chosen rows as evidence. The **Cases** tab (`g k`) tags each item true
  positive, false positive or not reviewed with a note, keeps the queries run
  (with Copy) and a timeline of your notes and changes, and exports a hunt report
  as **PDF** (written by Artemis, no extra dependency) or **Markdown**. The PDF
  uses the app's dark colours: a cover with the analyst's name, verdict tiles
  and a breakdown bar, finding cards, query blocks, an evidence table and a
  timeline.
- **Documentation PDF.** `py -m artemis --docs-pdf PATH [--docs-author NAME]`
  prints the Docs tab, with every screenshot, as a dark PDF with the Artemis
  logo, a contents page and page numbers (needs Playwright at build time).
- **Themes.** Settings > Appearance switches between Artemis dark, Light,
  Terminal green, SOC navy and High contrast; the choice is remembered.
- **Small windows.** When the header does not fit on one line the tabs move to
  their own row, so nothing is cut off.
- **Organized Settings menu.** The gear menu groups features under three
  headings (Import, export and share hunts; SIEM and EDR connections; Sigma and
  YARA rules), each option named for what it does.
- **Team sharing.** **Settings > Import, export and share hunts > Share a hunt pack with your team...** exports any mix of hunts,
  YARA and Sigma rules, SIEM environments and campaigns as one
  `.artemis-pack.yaml` file, and imports one with a preview: choose the items,
  then skip, replace or keep both for the ones you already have. Packs never
  carry a token; server addresses and campaign notes stay out unless you ask.
- **Threat actor profiles.** The **Threat actors** tab (`g a`) has 40 well-known
  groups from MITRE ATT&CK (APT28, APT29, Sandworm, Volt Typhoon, Lazarus, FIN7,
  Scattered Spider, ...) with aliases, attribution, motivation, targets, tools and
  their techniques by tactic, marked where Artemis has queries. **Build hunt plan**
  opens a ready hunt plan for the group.
- **Group-IB Threat Intelligence.** Connect with your TI portal user name and API
  key (kept in memory for the session only, https only, read-only) to pull more
  threat actor profiles and the ATT&CK techniques of their threat reports, review
  them and save the ones you want. Actor and report JSON exported from Group-IB can
  be imported instead.
- **YARA Forge sync.** **Settings > Sigma and YARA rules > Update YARA rules from YARA Forge...** downloads the
  latest YARA Forge release (core, extended or full) and shows which rules are
  new, changed or removed before installing it. Your own YARA rules are never
  touched, and one click goes back to the rules built into Artemis.
- **Docs tab updated** for every feature above, with screenshots.
- **Docs tab.** The header switch is now **Techniques | Rules | Docs** (`g d`).
  The Docs tab explains every feature with screenshots of the app: platforms,
  query cards, Connect SIEM, My hunts, Sigma, YARA, the Rules tab, Import,
  Settings and customizing platforms. It has a table of contents, a search box
  (`/`) and click-to-zoom screenshots, and works offline: the screenshots are
  inlined into the page from `artemis\ui\docs\`.
- **Connect SIEM.** Point Artemis at your own Splunk, QRadar or Elastic and it
  builds every hunt for *your* environment: your indexes, sourcetypes, log
  source types or datasets, and your field names. See "Connect SIEM" below.
- **SentinelOne.** The `EDR / XDR` group also renders S1QL 2.0, the query
  language of Singularity Deep Visibility / Event Search on the Singularity Data
  Lake (dotted fields such as `tgt.process.cmdline`, not the retired S1QL 1.0
  names). Sigma rules and "Build once" hunts convert to it. Ships `docs-only`.
- **CrowdStrike Falcon and Cortex XDR.** A new `EDR / XDR` group in the platform
  menu renders hunting queries in CrowdStrike Query Language (CQL, the LogScale
  syntax of Falcon Advanced Event Search / Next-Gen SIEM) and in Cortex XDR XQL.
  Sigma rules convert to both as well (curated, SigmaHQ, generated and your own),
  and "Build once" hunts compile to them. Both ship `docs-only`.
- **KEDR Expert 8.0 (on-prem).** Now a supported `docs-only` platform with SQL
  queries for the 8.0 event model. The 8.0 help names no `EventType` values, so
  until you add them (see "KEDR Expert 8.0" below) its cards say
  `not collected on KEDR Expert 8.0` instead of guessing.
- **SIEM platforms.** Besides Kaspersky KATA/KEDR, Artemis now renders hunting
  queries for QRadar (AQL), Splunk (SPL) and Elastic (KQL, EQL and ES|QL).
  Targets are grouped in the dropdown; every new SIEM target ships `docs-only`.
- **Full ATT&CK catalog.** The technique list covers all Enterprise ATT&CK
  techniques (deprecated and revoked ones are dropped). Techniques without a
  hand-written detection show their coverage honestly instead of empty cards.
- **Bundled SigmaHQ.** Windows rules from SigmaHQ are converted at build time
  and appear as `auto` cards with the Sigma status, level, author and rule id.
  Hand-written cards are labelled `curated`.
- **My hunts.** Add your own hunts (paste a query or build one from fields),
  keep them next to the built-in cards and share them as one file.
- **Sigma per technique.** Every technique can show Sigma rules from three
  sources, with a conversion strip for all 17 platforms, plus Add/Edit Sigma
  for your own.
- **Rules tab.** One list of every YARA and Sigma rule, with filters and
  multi-select download.
- **Bulk import.** Many hunts and rules at once from a spreadsheet, a folder,
  pasted text or Artemis files.
- **Responsive window.** Resizes, remembers its place, and zooms 80-150 %.
- **YARA.** Each technique can show YARA rules: curated ones, YARA Forge rules
  and your own, with the reason each rule was mapped to the technique.

### Assumed data per SIEM

| Target | Assumed data source |
|---|---|
| Splunk (SPL) | Sysmon through the Splunk Add-on for Sysmon |
| Elastic (KQL, EQL, ES\|QL) | Elastic Agent or Winlogbeat, ECS fields |
| QRadar (AQL) | Sysmon through WinCollect with the Microsoft Windows Security Event Log DSM |
| Microsoft Sentinel (KQL) | ASIM parsers (`_Im_ProcessCreate`, `_Im_FileEvent`, `_Im_RegistryEvent`, `_Im_NetworkSession`, `_Im_Dns`) and `SecurityEvent` |
| Microsoft Defender XDR (KQL) | Defender for Endpoint advanced hunting (`DeviceProcessEvents` and the other `Device*` tables) |
| CrowdStrike Falcon (CQL) | Falcon sensor telemetry (`#event_simpleName` events) in Advanced Event Search |
| Cortex XDR (XQL) | Cortex XDR agent data in the `xdr_data` dataset |
| SentinelOne (S1QL) | Singularity agent telemetry in Deep Visibility / Event Search (`endpoint.os == "windows"`) |

If your data differs, copy the shipped target file under the same name into
`content\versions\` beside `Artemis.exe` and edit it; overrides match by file
name. The files are `splunk_sysmon.yaml`, `qradar_wincollect.yaml`,
`elastic_kql.yaml`, `elastic_eql.yaml`, `elastic_esql.yaml`, `sentinel_kql.yaml`,
`defender_xdr_kql.yaml`, `crowdstrike_falcon.yaml`, `cortex_xdr_xql.yaml`, the shared Elastic
field map `elastic_ecs_fields.yaml` and `kata_7_1.yaml` (also `kata_7_0`, `kata_6_1`, `kata_6_0`, `kata_5_1`,
`kata_5_0`, `kedr_8_0`). Typical edits:

- narrow `index=*` in the Splunk target to your Sysmon index,
- fix the QRadar property names to match your log source mapping,
- set `status: verified` once you have run the queries on your platform.

A broken override file (bad YAML, missing keys, unknown dialect, bad template)
does not stop the app: the shipped file with the same name is used instead and
the problem is listed in the error banner.

### Notes on dialects

- **Elastic KQL** matches case-sensitively. Values use typical Windows casing;
  widen with variants if your data differs.
- **EQL** cards are single-event queries only (no sequences).
- **ES|QL** lowercases both sides of comparisons (`TO_LOWER`), so matching is
  case-insensitive; patterns containing wildcard characters are rejected rather
  than guessed.

## My hunts

Use **Add hunt** on a technique to write your own. A hunt is one of two kinds:

- **Raw:** you paste the query for a platform and Artemis stores and shows it
  byte for byte. It is never rewritten or checked: the card says
  `Your query — not checked by Artemis`, so test it on your platform yourself.
- **Build once:** you describe the detection with the same fields the curated
  cards use and Artemis compiles it for every platform, with the same
  refusals (an unmapped field, `%` on AQL, more than 25 conditions on KATA).
  A hunt that cannot run on a platform still saves; that platform shows why.

Your hunts are green `mine` cards with Edit, Duplicate and Delete.

**Where they are stored:** `%LOCALAPPDATA%\ArtemisThreatHunter` (one YAML file
per technique in `my-hunts\`, one `.yar` file per technique in `my-yara\`, your
Sigma rules in `my-sigma\`, and `window.json` and `settings.json` for the window
and zoom).
Set the environment variable `ARTEMIS_DATA_DIR` to use another folder. The
settings (gear) menu has **Open data folder**.

**Sharing:** **Export my hunts to a file** writes `.artemis-hunts.yaml`; a teammate uses
**Import hunts from a file…**. When an id already exists you choose keep both, replace or
skip, and nothing is overwritten silently. A broken file does not stop the app;
the problems are listed and the other hunts still load. The exported HTML
shows your hunts read-only.

## YARA

Technique cards can carry a YARA section. Every rule shows where it came from:

- `curated`: written for Artemis (`content\yara\curated\*.yar`).
- `yara-forge`: from YARA Forge's core rule set, converted at build time.
- `mine`: rules you added yourself.

**How a rule got on a technique** is shown on the card, so you can judge it:
`ATT&CK id in rule` (the rule's own metadata names the technique), `keyword
'<k>'` (a keyword in the rule matched `content\yara_attack_map.yaml`) or
`curated` (mapped by hand). Keyword mapping is a guess; review before relying
on it. Licence and author are shown per rule. YARA Forge rules keep their own
licences, which include the Elastic License 2.0 for Elastic rules; see `NOTICE`.

**Where to run a rule:** a KATA YARA scan task, the `yara` CLI, Velociraptor or
THOR. Artemis does not run rules; it gives you the text to copy.

**YARA doesn't apply to everything.** Techniques that leave no file or memory
artifact to match (for example network or user discovery with built-in tools)
say so instead of showing an empty list; the list is
`content\yara_not_applicable.yaml`. Other techniques without rules show
`No YARA rules yet`.

## Sigma

Technique pages have a Sigma section under YARA. Each rule shows its source:

- `sigmahq`: converted at build time from SigmaHQ's Windows rules (Detection
  Rule License 1.1; author and licence are shown per rule).
- `generated`: written by Artemis from its own curated detections. **Experimental:
  review before deploying.** They are tied to the hunting query they came from
  (the rule says which curated detection it was generated from).
- `mine`: rules you added, and rules Artemis generated from the hunts you
  built with "Build once". Sigma generated from your own hunts carries no
  licence.

Each card shows level, status, author, licence and how it was mapped to the
technique, the highlighted rule text with Copy and Download .yml (bytes exactly
as stored), and a strip of 17 dots, one per platform (Kaspersky versions,
SIEMs and EDR/XDR). A dot says whether the rule converts to a query there; hover or read the
reason when it does not.

**Empty states.** A technique without a Sigma rule says why: `Sigma doesn't
apply: <reason>` (for example Reconnaissance), `No Sigma rule yet for this
technique's platforms (Linux, macOS or cloud)`, or `No Sigma rules yet`. Linux and
macOS Sigma rules (process, file and network) convert like Windows ones.

**Add / Edit Sigma.** `Add Sigma` on a technique (or in the Rules tab) opens an
editor: paste the rule, pick the techniques, and a live preview shows parse
errors with line numbers, any technique id that is not in the ATT&CK catalog,
and the conversion for all 17 platforms plus the query for the platform in the
header. **The technique list you choose is authoritative:** it is what the rule
is filed under, whatever its `attack.t...` tags say (the tags only pre-fill the
list). If the rule id is already yours you choose Replace, Keep both or Cancel.
Text pasted into the editor is stored with LF line endings (the browser text box
normalises them); rules imported from a file or folder keep their line endings,
CRLF included, exactly.
If you save a copy of a SigmaHQ rule it is stored as yours (`mine`). Mine rules
also have Edit, Duplicate and Delete.

**Preview a Sigma folder (this session only)** in the gear menu (Sigma and YARA rules) converts a folder of
Sigma rules for this session. Nothing is saved; use Import (below) to keep them.

## Rules tab

The **Techniques | Rules | Docs** switch in the header (or `g t` / `g r` / `g d`) opens a
library of every YARA and Sigma rule, whichever technique it is on.

- **Tabs:** `YARA (n)` and `Sigma (n)`, with the source and counts.
- **Search** (`/`) covers name, id, techniques, tags, author and the rule text.
- **Filters:** source, tactic, technique (sub-techniques included), and for
  Sigma level, status and "Converts on <platform>"; for YARA compiled yes/no/unknown.
  **Reset** clears them. **Sort:** name, technique, source, level, or yours
  changed most recently.
- **Selection:** checkboxes, Ctrl-click, Shift-click ranges, Space, and
  `Select all N`. **Download .yar** (YARA, one file with a credits header and
  shared helper rules once) or **Download .zip** (Sigma, one `.yml` per rule plus
  `LICENSES.txt`). A rule whose name clashes with a different rule is left out of
  the `.yar` and listed in its header.
- **Detail:** the rule, where it is mapped and why, and for Sigma the 17-platform
  conversion, each with an `Open` button that jumps to the technique on that
  platform.
- Mine rules have Add / Edit / Duplicate / Delete. The exported HTML has the
  same list, read-only.

If a rule does not convert on a platform the reason is shown rather than an empty
query. An empty list says what filter to widen.

## Import (many hunts and rules)

The gear menu has **Import, export and share hunts > Bulk import hunts and rules…** and the Rules tab has an **Import** button. It reads from four sources
and shows a preview table before anything is written:

- **Spreadsheet:** `.csv` or `.xlsx` (sheet `hunts`, else the first sheet).
  Columns: `technique_id`, `platform`, `title`, `query` are required;
  `description`, `false_positives`, `author` are optional. Unknown columns are
  ignored and listed. The `platform` is a target id (`splunk_spl`, `kata_7_1`)
  or its label as shown in the dropdown. Rows with the same technique and title
  join into one hunt with a query per platform. `Download template` gives a CSV
  or XLSX to start from. Cells are never evaluated.
- **Folder:** every `.yml/.yaml` Sigma rule and `.yar/.yara` YARA file below it.
  Other files are counted and skipped.
- **Paste many:** text split by marker lines. `### T1059.001 | splunk_spl | Encoded PowerShell`
  starts a hunting query, `### T1059.001 | sigma` a Sigma rule and
  `### T1059.001 | yara` a YARA rule. Text before the first marker is rejected.
- **Artemis files:** `.artemis-hunts.yaml` exports from a teammate.

Rules with no technique are listed as `Need a technique`: assign one (or one for
all of them) in the preview. Sigma `attack.t...` tags are used when present.

**Duplicates** are checked per kind and you choose per row, or for all at once:
a hunt with the same technique and title, a Sigma rule with the same id (or the
same text when it has no id), and a YARA rule with the same name. Hunts and Sigma
offer Skip / Replace / Keep both; YARA offers Skip / Replace; a rule already
bundled from SigmaHQ offers Skip / Import anyway. The default is Skip, so
nothing is overwritten silently.

**Limits.** At most **5,000** items per import (pick a sub-folder or split the
file). A CSV that is not UTF-8 is read as Windows-1252, which is Excel's default
CSV encoding, with a warning to check non-English characters; if it is neither
the import says so (save as CSV UTF-8). The delimiter is detected (comma, semicolon or tab) and a
UTF-8 byte-order mark is accepted.

**While it runs.** A progress bar counts items; a large import can take a while.
The window cannot be closed, and editing hunts or rules anywhere else in Artemis
is paused, until it finishes. The result lists what was imported, skipped,
rejected and failed; **Save report** writes `import-report.txt`.

## Run

Python 3.10 - 3.13 is required for building (pywebview and PyInstaller wheels lag the newest releases).

    py -m pip install -r requirements.txt
    py -m artemis                              # desktop window (pywebview)
    py -m artemis --export-html artemis.html   # standalone offline HTML to share

The exported HTML works in any browser (it includes the Rules tab and Sigma
section); adding, editing, importing and native "save file" dialogs need the
desktop window.

The window opens at 90 % of the screen's work area, remembers its size,
position and maximised state, and works down to 1024 x 640 (under 1100 px the
technique list becomes a drawer). **Ctrl +**, **Ctrl -**, **Ctrl 0** and
**Ctrl + mouse wheel** zoom the interface from 80 % to 150 %; it is remembered,
and also in the gear menu.

By default the export holds the curated cards plus your own hunts, YARA and
Sigma rules (from the data folder), the generated Sigma rules and the curated
YARA rules (a few MB). Add `--with-sigma` to include the bundled SigmaHQ
detections:

    py -m artemis --export-html artemis-full.html --with-sigma

SigmaHQ rule text is left out by default (the rows keep their metadata); add
`--with-sigmahq-text` (which implies `--with-sigma`) to include it, so those rules can be read and downloaded
from the exported page:

    py -m artemis --export-html artemis-full.html --with-sigma --with-sigmahq-text

YARA Forge rule text is left out by default (each rule carries its own
licence, and the set is large); add `--with-yara-forge` to include it:

    py -m artemis --export-html artemis-full.html --with-sigma --with-yara-forge

The export never includes the path of your local data folder.

With a full bundle (built by `build_windows.bat`) that file can be large
(the curated-only export measured about 3.6 MB; Sigma adds every converted rule for
every platform), so it opens more slowly.

## Connect SIEM

Settings (gear) > SIEM and EDR connections > **Map SIEM fields and log sources…** (Connect SIEM) reads where your Windows, Sysmon and
PowerShell events live and what their fields are called, then saves an
*environment*: a new platform in the menu (e.g. `Production (SPL)`, status
`your SIEM`) whose queries are ready to paste and run. Discovery only reads;
nothing in your SIEM is changed.

| SIEM | Live (read-only token) | Offline import |
|---|---|---|
| Splunk | REST API (port 8089), authentication token of a user whose role can search the Windows indexes. Runs one search: `stats count dc(*) AS * by index sourcetype source EventCode` over a sample | Run the search Artemis shows, Export > CSV, import the CSV |
| QRadar | Authorized service token with a read-only profile. Reads `GET /api/ariel/databases/events` (property names) and runs one AQL count per log source type and Event ID | Save that API response (`/api_doc`) as JSON and export the AQL result as CSV; import both |
| Elastic | Elasticsearch API key with `read` + `view_index_metadata`. Reads `_field_caps` (fields that hold data) and one `_search` with aggregations (`size: 0`) | Run the two Dev Tools requests Artemis shows, save both responses, import them |

The token is used for that connection only: it is never written to disk or kept
after the window closes. TLS certificates are checked by default; choose your
CA file for a private CA, or untick the check for a lab server.

**Review the mapping.** For each event type Artemis proposes the source that
holds it (`Found`), the Sysmon/PowerShell source when the sample just had no
such event (`Not in sample`), or `Not collected`. Each Artemis field gets the
name your SIEM uses: kept from the shipped target when it exists, otherwise
matched from known Sysmon, Windows, Splunk CIM, ECS and QRadar names
(`content/siem_discovery.yaml`). Change any of them, `Preview` the filters and
save. A field or event type you mark as not collected makes those hunts say so
instead of returning a query that matches nothing.

Environments are stored as ordinary target files in the data folder
(`siem-profiles/env_*.yaml`, with the discovery result, so you can reopen and
edit them without reconnecting). Re-run Connect SIEM when your sources change.

## Query dialects

- KATA 7.x: `==` comparisons with `*` wildcards (e.g. `FileFullName == '*\cmd.exe'`).
- KATA 5.0 - 6.1: `CONTAINS`, `STARTS`, `ENDS` operators instead of wildcards.
- KEDR Expert 8.0: SQL, ``SELECT * FROM `events` WHERE <event filter> AND (<conditions>)``,
  case-insensitive `ILIKE` with `%` wildcards. Escaping follows ClickHouse rules
  (KEDR Expert 8.0 runs on OSMP/KUMA): a backslash in a value is written `\\\\`,
  `%` as `\\%`, `_` as `\\_` and `'` as `\'`. Check one query in your console.
- CrowdStrike Falcon (CQL): `#event_simpleName=<event> event_platform=Win (<conditions>) | table(...)`.
  Plain `field=value` is case-sensitive in CQL, so every condition is a
  case-insensitive regex such as `CommandLine=/\/create/i` (anchored with `^`/`$`
  for equals, starts with and ends with; regex characters and `/` escaped). A
  leading `C:\` also matches Falcon's `\Device\HarddiskVolumeN\` paths. Falcon
  has only the parent's file name (`ParentBaseFileName`), so a parent "ends with
  `\winword.exe`" becomes `ParentBaseFileName=/^winword\.exe$/i`; other parent path
  or parent command line matches show as not available. This is the current
  LogScale-based CQL, not the legacy Splunk-based Falcon Event Search.
- Cortex XDR (XQL): `config case_sensitive = false | dataset = xdr_data | filter <event filter> and (<conditions>) | fields ...`,
  with `=`, `contains`, and `in ("x*")` / `in ("*x")` for starts/ends with. A
  value containing `*` is refused (it would be a wildcard). On process start the
  new process is `action_process_*` and the parent `actor_process_*`.
- Microsoft Defender XDR and Sentinel (KQL): `<table or parser> | where <conditions>`,
  with the case-insensitive `=~`, `contains`, `startswith` and `endswith` (`!~` and
  `!contains` ... when negated) and verbatim strings (`@"C:\Windows"`). Port,
  event id and logon type fields compare as numbers.
- SentinelOne (S1QL 2.0): `endpoint.os == "windows" AND <event filter> AND (<conditions>)`,
  every match case-insensitive: `in:anycase ("x")` for equals, `contains:anycase "x"`,
  and `matches "(?i)^x"` / `matches "(?i)x$"` (regex-escaped) for starts/ends with.
  On process creation the new process is `tgt.process.*` and the parent `src.process.*`;
  on other events the acting process is `src.process.*`. Unconfirmed event types
  and fields are listed as UNVERIFIED in `content/versions/sentinelone_s1ql.yaml`.

### Version support

| Platform | Status | Notes |
|---|---|---|
| KATA 7.1, 7.0, 6.1, 6.0, 5.1, 5.0 | docs-only | Some `EventType` values unverified (cards say so) |
| KEDR Expert 8.0 (on-prem) | docs-only | No `EventType` value in the 8.0 help: every event kind is "not collected" until you add the values |
| QRadar, Splunk, Elastic (KQL, EQL, ES\|QL), Microsoft Sentinel (KQL) | docs-only | See "Assumed data per SIEM" |
| Microsoft Defender XDR (KQL) | docs-only | Windows event log and DNS hunts are not mapped (no matching advanced hunting table) |
| CrowdStrike Falcon (CQL), Cortex XDR (XQL), SentinelOne (S1QL) | docs-only | Windows event logs are not mapped on Falcon; process access, injection, WMI and pipe hunts are not mapped on either |

### KEDR Expert 8.0: add the event type values

The KEDR Expert 8.0 help lists the event types (Process, File Create, ...) but
never the `EventType` strings stored in `events`. To find yours, run in the
KEDR console:

```sql
SELECT EventType, count(ID) FROM `events` GROUP BY EventType
```

Then create `content\versions\kedr_8_0.yaml` beside `Artemis.exe` holding only
the id and the values you found: one value per event kind, or a list when a
kind covers several 8.0 types (rendered as `EventType IN (...)`), e.g.

```yaml
id: kedr_8_0
event_types:
  process_start: <value for Process>
  file_change: [<File Create>, <File Modify>, <File Rename>, <File Delete>]
```

Such a file (only `id`, `event_types` and optionally `caveats`) is merged onto
the shipped target, so field mappings still come from new releases. A full copy
of the shipped file also works, but then freezes every other mapping. The
comments in the shipped file say which 8.0 event types (and help page ids) belong
to each kind. Restart Artemis; kinds with values get queries.

Pick the version that matches your console; Artemis emits the matching syntax.

## Verify a version

Every version ships as `docs-only`: queries are built from the documentation,
not tested on a live console. To promote one:

1. Run its queries in your KATA/KEDR console and confirm they parse and return sensible results.
2. Edit that version's file in `content\versions\` (e.g. `kata_7_1.yaml`) and set `status: verified`.
3. Restart Artemis. When running the exe, put the edited file in `content\versions\` beside it (see "Assumed data per SIEM"), or rebuild.

## Add or override a technique

Drop a YAML file into `content\techniques\` next to `Artemis.exe` (or into the
repo's `content\techniques\` when running from source). A file with an existing
technique ID overrides it; a new ID adds one. Invalid files are listed in the
error banner instead of crashing the app.

## Preview a Sigma folder (this session only)

Gear menu, Sigma and YARA rules, **Preview a Sigma folder (this session only)**: choose a folder of Sigma
rules. Rules tagged `attack.tNNNN` whose fields map through
`content\sigma_taxonomy.yaml` are converted and merged into the technique list;
the rest are listed with a reason. It lasts for the session and saves nothing;
to keep rules, use Import or Add Sigma.

## Build the Windows exe

Double-click `build_windows.bat` (or run it from Command Prompt). It:

1. finds Python 3.10–3.13 through the `py` launcher,
2. creates an isolated build environment in `.venv-build\`,
3. installs PyYAML, pywebview, openpyxl (spreadsheet import; bundled into the exe) and PyInstaller (internet needed the first time),
4. downloads MITRE ATT&CK Enterprise and builds `content\attack_catalog.json`,
5. downloads SigmaHQ,
6. downloads the YARA Forge core rules,
7. builds `content\yara_bundle.json` from them (installs `yara-python` to compile every curated and Forge rule; the dropped-rules list is saved to `build\yara_bundle_dropped.json`),
8. converts the SigmaHQ Windows rules into `content\sigma_bundle.json`, keeping each rule's text (prints converted and skipped counts; the skipped-rules list is saved to `build\sigma_bundle_skipped.json`),
9. self-tests the app by rendering it offline with the generated data,
10. packages it and checks the exe exists.

The generated files are git-ignored and bundled into the exe. The downloads are
the only network use, and only at build time. The finished app never touches
the network.

**Offline or failed download:** the script prints a `WARNING` and carries on.
Without the ATT&CK download the app uses its built-in technique list; without
the SigmaHQ download it is built without the bundled Sigma detections (curated
cards and the folder import still work); without the YARA Forge download only
the curated YARA rules ship. If `yara-python` cannot be installed (it needs a
wheel for your Python version), the script warns that validation is skipped and
carries on; any curated rule that fails to compile is named in a `WARNING`. The system proxy is used, with your Windows credentials if it asks for them; if the proxy needs other credentials, the download fails and the script falls back.

Output: `dist\Artemis.exe` (one file, no console window, Artemis bow-and-arrow icon from `artemis\ui\artemis.ico`). Put a `content\`
folder beside it to add or override techniques.

`--onefile` unpacks itself into `%TEMP%` on every start. AppLocker policies and
EDR products (Kaspersky included) may block or flag that. If so, build a folder
version instead:

    build_windows.bat onedir

Output: `dist\Artemis\Artemis.exe` (copy the whole `dist\Artemis\` folder).

### ATT&CK download options

The catalog step downloads MITRE's `enterprise-attack.json` (about 45 MB) with
`curl.exe` (progress is shown; it falls back to PowerShell and the Windows proxy
if curl fails, with a 15-minute limit), then builds the catalog (about 30 seconds).

- Skip it entirely: `build_windows.bat noattack` (built-in technique list).
- Build offline or behind a strict proxy: download
  `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json`
  in a browser, save it next to `build_windows.bat`, and run the script.

### SigmaHQ download options

The SigmaHQ step downloads about 30–60 MB with `curl.exe` (progress is shown;
it falls back to PowerShell and the Windows proxy if curl fails) and unpacks only
the Windows rule folders with Windows' built-in `tar.exe`.

- Skip it entirely: `build_windows.bat nosigma` (curated queries only).
- Build offline or behind a strict proxy: download
  `https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip` in a browser,
  save it as `sigma-master.zip` next to `build_windows.bat`, and run the script.
- Options combine: `build_windows.bat onedir nosigma`.

### YARA Forge download options

The YARA step downloads the core rule set (a few MB) from
`https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip`
the same way as SigmaHQ (`curl.exe`, then PowerShell and the Windows proxy).
After install, **Settings > Sigma and YARA rules > Update YARA rules from YARA Forge...** updates it from inside the app.

- Skip it entirely: `build_windows.bat noyara` (curated YARA rules only).
- Build offline or behind a strict proxy: download
  `yara-forge-rules-core.zip` from the YARA Forge releases page, save it next
  to `build_windows.bat`, and run the script.
- Options combine: `build_windows.bat onedir noattack nosigma noyara`.

## Licence

Artemis Threat Hunter is released under the MIT License, Copyright (c) 2026
Mohamed Ehab Osman; see `LICENSE`. The MIT licence covers the Artemis code and
its curated content. Third-party content keeps its own terms (below).

## Credits

See `NOTICE`: MITRE ATT&CK(R) (used under the ATT&CK Terms of Use), SigmaHQ
rules and the Sigma rules generated from curated content (Detection Rule
License 1.1), YARA Forge (per-rule licences) and openpyxl / et_xmlfile (MIT). The
About panel credits MITRE, SigmaHQ and YARA Forge (openpyxl / et_xmlfile are
credited in `NOTICE`).

## Known limitations

- KEDR Expert 8.0 produces no queries until you add its `EventType` values
  (the 8.0 help does not state them); its LIKE escaping follows ClickHouse rules
  rather than the 8.0 help, which does not define it.
- Some EventType values are unverified (docs-only); check them against your console. Cards for those say "EventType filter omitted" and may match other event types.
- Queries are starting points for hunting, not tuned detections. Expect to adjust for your environment.
- Windows Security and System Sigma rules share one event model, so a converted
  System-log EventID hunt may also match the same EventID in other channels.
- KATA cannot express a literal `*` or `?` in a value; such values are refused
  there (other platforms are unaffected).
- Importing 300 or more hunts for a single technique is slow (about 43 s for
  300), because that technique's file is rewritten for each hunt.
- Generated Sigma rules are experimental: review them before deploying.
- Run returns at most 1,000 rows per query. Elastic KQL, Kaspersky, CrowdStrike,
  Cortex XDR and SentinelOne queries are copy-only (Elastic KQL can be exported).
- QRadar export is a guided manual step: its REST API cannot create a saved
  search from AQL.
- Testing `.evtx` files needs Windows (`wevtutil`); elsewhere export the events
  as XML or JSON first.
