# Artemis Threat Hunter — Rules Library, Sigma for Every Technique, Bulk Add — Design

Date: 2026-12-02
Status: Approved by the user ("Approve", 2026-12-02 22:29 Cairo). Choices marked *(Claude's call)* were made on the user's behalf.
Builds on: `2026-12-02-my-hunts-and-yara-design.md` (My hunts + YARA, on branch `feat/artemis` at 61d7a29)

## 1. Intent

The user, a SOC Tier 2 threat hunter, asked for four things in one message thread:

1. **Sigma rules for all the TTPs.** Each technique shows real Sigma rules (the YAML), not only the queries converted from them.
2. **Add YARA and Sigma rules myself**, not only hunting queries.
3. **Another tab with all the YARA and Sigma rules**, in addition to where they already appear under each technique and platform.
4. **Bulk add** for hunting queries (and, by extension, rules), from all four sources he picked: spreadsheet/CSV, a folder of Sigma `.yml` files, many items pasted at once, and Artemis export files.

Why: Sigma and YARA are what he hands to other tools (the KATA YARA scan task, SIEM content pipelines, colleagues). Today Artemis shows Sigma only as converted queries and YARA only per technique, and adding content is one item at a time.

## 2. Goals

### 2.1 Rules tab (library)
- A top-level view switch in the header: **Techniques** (today's view) | **Rules**. *(Claude's call: a view switch, not a third pane, so the library gets the full width.)*
- The Rules view has two tabs: **YARA** and **Sigma**, each with a count.
- One list per tab containing every rule Artemis holds, whatever its source:
  - YARA: `curated`, `yara-forge`, `mine`.
  - Sigma: `sigmahq`, `generated`, `mine`.
- The list does not depend on the selected platform. It looks the same on every platform. The rules still appear under each technique as today.
- **Search** across rule name/title, rule id, technique ids, tags, author and rule text.
- **Filters:** source; tactic; technique (type-ahead); for Sigma also level (`informational`…`critical`), status, and "converts on <current platform>" (yes/no); for YARA also "compiled ok" (yes/no/unknown).
- **Sort:** name, technique, source, level (Sigma), modified (mine).
- **Row:** name/title, source pill, technique chips, level/status (Sigma), and a one-line description.
- **Detail pane** (right side) for the selected rule:
  - full highlighted rule text (textContent spans only);
  - source, author, licence, reference, mapping reason per technique (`ATT&CK id in rule`, `tag attack.t1059.001`, `keyword '<k>'`, `curated`, `filed by you`, `generated from curated detection "<title>"`);
  - Sigma only: per-platform conversion status for all 12 platforms (✓ converts / ✗ with the refusal or "not collected" reason), with a button to open the technique on that platform;
  - actions: Copy, Download (`.yar` / `.yml`), Open technique, and for `mine`: Edit, Duplicate, Delete.
- **Multi-select** (checkboxes, shift-click range, "select all filtered"):
  - YARA → **Download as one `.yar`** (rules de-duplicated by name; imports hoisted once; a header comment lists sources and licences).
  - Sigma → **Download as `.zip`** of `.yml` files, one per rule, named `<rule-id or slug>.yml`, plus a `LICENSES.txt` listing each rule's licence.
- **Performance:** must stay responsive with ~3,000 Sigma rules and ~2,000 YARA rules. The desktop API pages results (`list_rules(kind, query, filters, sort, offset, limit)`); the UI renders only visible rows (windowed list). The exported HTML embeds what it ships and filters in JS.

### 2.2 Sigma for every technique
- The technique detail gets a **Sigma** section below YARA, the same on every platform. Card fields mirror YARA cards: title, source pill, level, status, author, licence, mapping reason, highlighted YAML, Copy, Download `.yml`, and the per-platform conversion summary (compact).
- **SigmaHQ (`sigmahq`):** the original YAML text of every SigmaHQ rule the build downloads that carries at least one `attack.tNNNN` tag, including rules the converter skips. A skipped rule shows its skip reason ("no query conversion: unmapped logsource category …") instead of conversion ticks. The build keeps rule folders beyond `windows` only if Phase B–D folders are already extracted; this release keeps today's folders (`rules/windows`, `rules-threat-hunting/windows`, `rules-emerging-threats`). *(Claude's call: no new download scope in this release.)*
- **Generated (`generated`):** Artemis writes a Sigma rule from every curated detection (and every built-once `mine` hunt, shown with source `mine`, see 2.3) whose event kind and fields have a Sigma equivalent:
  - logsource from the event kind (reverse of `content/sigma_taxonomy.yaml`; `winlog` → `product: windows, service: security` with `EventID`);
  - field names are the SigmaHQ (Sysmon-style) names from the same taxonomy (reverse map); value modifiers from operators (`|contains`, `|startswith`, `|endswith`, `|all` where needed); the AST becomes named selections plus a `condition` (`selection and not filter`, `1 of selection_*` …);
  - `id`: a deterministic UUIDv5 from technique id + detection title, so the same detection always yields the same id;
  - `status: experimental`, `author: Artemis (generated)`, `tags: [attack.<tactic>, attack.tNNNN]`, `level` from the curated detection if present else `medium`, `falsepositives` from the detection, `description` from the detection plus "Generated by Artemis Threat Hunter from a curated detection — review before deploying";
  - a detection that uses a field or event with no Sigma equivalent gets **no** generated rule; the card area shows "No Sigma equivalent for <field>" in the detail (not an invented rule).
  - Round-trip test: every generated rule, fed back through Artemis's own Sigma converter, yields queries equal to the curated detection's queries on every platform where both exist.
- **Empty states** for a technique with no Sigma rule:
  - listed in `content/sigma_not_applicable.yaml` → `Sigma doesn't apply: <reason from the file>` (e.g. Reconnaissance and Resource Development techniques: "happens outside your environment's logs");
  - technique's ATT&CK platforms exclude Windows → `No Windows Sigma rule — Linux, macOS and cloud rules come with later phases`;
  - otherwise → `No Sigma rules yet`.
- Header summary gains `· <n> with Sigma`; a **Has Sigma** filter chip is added next to Has YARA.

### 2.3 Adding rules yourself
- **Add Sigma** (technique toolbar Sigma section, and Rules tab): a modal with one monospace textarea.
  - The YAML is parsed (safe load); it must be a mapping with `title`, `logsource` and `detection.condition`. Errors show inline with the line number.
  - Techniques come from its `attack.tNNNN` tags. In the modal the user can add or remove techniques; the **rule text is never modified** — chosen techniques are stored beside it (see 6.1). A rule with no tags and no chosen technique cannot be saved ("pick at least one technique").
  - Live conversion preview: the 12 platforms with ✓ / ✗ reason, and the query for the currently selected platform.
  - Saved rules become source `mine`, appear in the technique's Sigma section, in the Rules tab, and as **hunting-query cards** (source `mine`, note `From your Sigma rule "<title>"`) on every platform where they convert. Coverage counts them as mine.
  - Duplicate `id` against an existing mine rule → prompt Replace / Keep both (new id) / Cancel. A SigmaHQ id collision is allowed (it's the user's copy) and labelled.
- **Add YARA** keeps today's per-technique flow and is also available in the Rules tab with a technique picker (multi). Rules whose meta names ATT&CK ids are pre-filed by those ids.
- **Built-once hunts** also show a generated Sigma rule (source `mine`, author = hunt author) in their technique's Sigma section, so a hunt built in Artemis can be exported as Sigma. Raw pasted hunts do not (there is no structure to convert).

### 2.4 Bulk add
- One **Import** window (gear menu `Import…` and a button in the Rules tab) with four source tabs. Every source produces the same **preview table** before anything is written:
  - columns: kind (hunt / Sigma / YARA), technique(s), platform (hunts), title/name, status;
  - status: ✅ ready, ⚠️ duplicate (per-row choice Skip / Replace / Keep both, plus "apply to all"), ❌ rejected with the exact reason (unknown technique id, unknown platform, empty query, YAML error at line N, YARA parse error, no technique);
  - **Import N items** writes only ✅ and resolved ⚠️ rows; a result toast and a downloadable `import-report.txt` list what was imported, skipped and rejected.
  - Nothing is written until the user confirms; a crash mid-import leaves already-written items valid (atomic per file) and the report says how far it got.
- **Source 1 — Spreadsheet (`.csv`, `.xlsx`):**
  - Columns (header row, case-insensitive, order-free): `technique_id` (required), `platform` (required: a target id such as `kata_7_1`, `splunk_spl`, or its display label such as `Splunk SIEM (SPL)`; `all` is not accepted), `title` (required), `query` (required), `description`, `false_positives`, `author`. Unknown columns are ignored and listed once in the preview.
  - Several rows with the same `technique_id` + `title` and different platforms become **one** raw hunt with several platform queries.
  - Cells are taken byte-exact except the CSV/XLSX container's own line-ending normalisation; leading/trailing whitespace in `query` is preserved; a formula cell (`=…`) in XLSX is read as its cached value, and a cell starting with `=`, `+`, `-`, `@` in CSV is read literally (no evaluation).
  - CSV: UTF-8 with or without BOM; delimiter auto-detected among `,` `;` tab. XLSX: first sheet unless a sheet named `hunts` exists.
  - **Download template** button writes `artemis-hunts-template.csv` and `.xlsx` with the header and two example rows.
- **Source 2 — Folder:** pick a folder; it is scanned recursively for `.yml`/`.yaml` (Sigma) and `.yar`/`.yara` (YARA). Sigma files are filed by their tags; YARA by meta ids or the keyword map. Items that resolve to no technique appear as ❌ "no technique — assign" with a technique picker in the row (assigning flips it to ✅). Non-rule files are ignored and counted.
- **Source 3 — Paste many:** one large textarea. Items are separated by marker lines:
  - `### T1059.001 | splunk_spl | Encoded PowerShell` → a raw hunt query (technique | platform | title) — consecutive markers with the same technique + title and different platforms merge into one hunt;
  - `### T1059.001 | sigma` → the following text is a Sigma rule (techniques from the marker plus its tags);
  - `### T1059.001 | yara` → the following text is YARA.
  - Text before the first marker → ❌ "text before the first ### marker". A **marker syntax help** line sits under the textarea.
- **Source 4 — Artemis files:** pick one or more `.artemis-hunts.yaml` files; their hunts, YARA and Sigma entries are merged into one preview (duplicates across the chosen files are flagged too).
- **Export my hunts** (existing) also writes `sigma:` entries; the file format stays `artemis-hunts/1` with an added optional `sigma` key (old files without it still import).

### 2.5 Responsive UI (user request, 22:38)
- The app fits the screen it runs on, from a 1366×768 laptop to 1440p/4K monitors, at Windows display scaling 100–200 %.
- **Window:** opens sized to the screen's work area (about 90 % of width and height, centred) instead of a fixed 1280×800, with a minimum of 1024×640; it remembers its last size and position and whether it was maximised (stored in the data dir, `window.json`). *(Claude's call)*
- **Layout:** fluid, no horizontal scrolling at any supported width. Panes resize proportionally; the technique list collapses into a drawer below 1100 px and the detail/library panes stack below 900 px. Modals use a percentage of the viewport with max sizes.
- **Scale:** type, spacing and controls scale with the window (CSS custom properties driven by `clamp()` on viewport size), so text stays readable on 4K without huge gaps and still fits on 1366×768. A **zoom** control (Ctrl + / Ctrl − / Ctrl 0, and a gear-menu setting 80–150 %) lets the user adjust; the choice is remembered.
- The exported HTML gets the same responsive behaviour (zoom kept per browser via `localStorage`, wrapped in try/catch).

## 3. Non-goals
- Converting SigmaHQ Linux/macOS/cloud/network rules (that is Phases B–D).
- Pushing rules to KATA, a SIEM or a repo; scanning with YARA.
- Editing SigmaHQ/YARA Forge/curated rules in place (Duplicate → mine is the way).
- A visual Sigma builder (the hunt builder already covers structured logic; it emits Sigma).
- Sigma correlation/aggregation rules (shown in the library as text, never converted).

## 4. Anti-goals
- Inventing a Sigma rule for a technique with no log evidence, or a generated rule that does not mean the same as its source detection.
- Altering the text of any rule or pasted query the user supplied, on save, import or export.
- Importing anything the user did not see in the preview.
- Any user, rule or spreadsheet text reaching the UI as HTML (textContent only; spreadsheet cells included).
- A Rules tab that freezes the window with thousands of rules.
- Shared exports leaking local paths, or redistributing SigmaHQ / YARA Forge rule text by default.

## 5. Approaches considered

| | Rules library placement | Trade-off |
|---|---|---|
| A | Third pane beside technique detail | Cramped at 1024 px; two lists side by side |
| **B** | **Header view switch Techniques / Rules** (chosen) | Full width for a large list; one click to switch |
| C | Separate window | pywebview multi-window adds state sync for no gain |

| | Sigma "for every technique" | Trade-off |
|---|---|---|
| A | SigmaHQ text only | Leaves most curated-only techniques empty |
| **B** | **SigmaHQ + generated from curated + mine, honest empty states** (chosen) | Needs a reverse field map and a round-trip test |
| C | Write Sigma by hand for every technique | Hundreds of rules; slow, and duplicates curated logic |

| | Bulk add | Trade-off |
|---|---|---|
| A | Import straight to storage | Fast, but mistakes land silently |
| **B** | **Four sources → one preview → confirm** (chosen) | One review screen for every source |

## 6. Design

### 6.1 Data
- **SigmaRule** (new, `artemis/sigma_rules.py`): `rule_id` (Sigma `id` or deterministic slug), `title`, `text` (exact YAML), `source` (`sigmahq` | `generated` | `mine`), `author`, `license` (`DRL 1.1` for SigmaHQ, `DRL 1.1` for generated, user-given or empty for mine), `reference`, `level`, `status`, `tags`, `techniques`, `mapping` per technique, `logsource`, `convert_error` (skip reason or None), `origin` (generated: `technique_id` + detection title; mine: file name), `created`/`modified`/`author` for mine.
- **Sigma bundle:** `content/sigma_bundle.json` gains a `rules` array: every SigmaHQ rule with an ATT&CK tag (converted or skipped), with the fields above. Existing `detections` (ASTs) stay as they are; a converted detection carries its `rule_id` so cards and library rows link to each other. The bundle stays git-ignored and built by `--build-sigma-bundle`.
- **My Sigma:** `<data dir>\my-sigma\<rule_id>.yml` holds the exact text; `<data dir>\my-sigma\index.yaml` maps `rule_id → {techniques: [...], created, modified, author}`. Writes are atomic; the index is rewritten atomically after the rule file. A rule file without an index entry is loaded with techniques from its tags and listed in load errors if it has none.
- **Export file:** `{format: artemis-hunts/1, hunts: [...], yara: [...], sigma: [{rule_id, text, techniques, author, created, modified}]}`.

### 6.2 Engine
- `artemis/sigma_rules.py`: parse/validate a Sigma text (title, logsource, detection.condition; returns line-numbered errors), technique extraction from tags, conversion of one rule text to a `Detection` via the existing `_convert` path (refactored to accept text, not only a path), `generate_sigma(detection, technique) -> str | None` plus the reason when None, and the reverse taxonomy map.
- `artemis/myhunts.py` (or a sibling `artemis/mysigma.py` if it keeps files focused *(builder's call)*): `save_sigma`, `delete_sigma`, `load_my_sigma`, export/import of `sigma:` entries, same one-winner and atomic-write rules as hunts.
- `artemis/bulk.py`: `parse_csv(path)`, `parse_xlsx(path)` (openpyxl, read-only, `data_only=True`), `parse_folder(path)`, `parse_paste(text)`, `parse_artemis_files(paths)` → a list of preview items `{kind, techniques, platform, title, payload, status, reason, duplicate_of}`; `apply(items, choices)` writes through the existing save functions and returns the report. No write happens in the parse functions.
- `CardStore`: `sigma(technique_id)`, `sigma_coverage()`, and a library index for both kinds with `list_rules(kind, query, filters, sort, offset, limit) -> {total, items}` and `get_rule(kind, rule_id)`. Mine Sigma rules compile to cards like any detection (source `mine`).
- `Api` gains: `list_rules`, `get_rule`, `save_sigma`, `delete_sigma`, `preview_sigma`, `download_rules(kind, rule_ids)` (writes `.yar` or `.zip` through a save dialog), `bulk_parse(source, args)`, `bulk_apply(items, choices)`, `save_template(fmt)`. Every method returns `{"error": msg}` instead of raising; mutating calls return the new payload.
- **openpyxl** is added to `requirements.txt` (pure Python; bundled into the exe).

### 6.3 UI
- Header: a segmented **Techniques | Rules** switch left of the platform picker; keyboard `g t` / `g r` *(Claude's call)*.
- Rules view: left filter column (search, source, tactic, technique, level/status, converts-on-platform, compiled), centre windowed list with a sticky header and multi-select bar ("N selected · Download · Clear"), right detail pane. At 1024 px the detail pane overlays the list.
- Technique detail: Sigma section below YARA, same card language; **Add Sigma** button in desktop mode.
- Import window: tabs Spreadsheet | Folder | Paste many | Artemis files; each tab's input area above a shared preview table with per-row choices; footer "Import N items" disabled until at least one row is importable.
- Exported HTML: Rules view present and read-only. It embeds curated YARA, generated and mine Sigma, mine YARA, and SigmaHQ **metadata** (title, id, techniques, level, status, conversion status) without rule text unless `--with-sigmahq-text` is passed; YARA Forge as today (`--with-yara-forge`). Rows whose text is not embedded say "Rule text not included in this export".

### 6.4 Build
- `--build-sigma-bundle` also writes the `rules` array (text included). No new download.
- `pip install` gains openpyxl via `requirements.txt`.
- README: Rules tab, Sigma section, Add Sigma, bulk import (with the CSV columns and paste markers), new export flags. NOTICE: generated Sigma rules are derived from Artemis curated content; SigmaHQ text is DRL 1.1 with attribution.

## 7. Constraints carried forward
- textContent-only UI; byte-exact user text; atomic writes; one-winner invariant for anything stored per user; Api never raises; offline runtime; honest "not collected"; KATA 25-condition limit; bat stays CRLF.

## 8. Risks
- **Generated Sigma fidelity.** Mitigated by the round-trip test and the "experimental / review before deploying" label.
- **Size.** SigmaHQ text adds a few MB to the bundle (desktop only by default). The windowed list and paged API keep the UI fast.
- **Spreadsheet quirks** (Excel re-saving CSV in the local code page, merged cells). The preview shows exactly what was read; rejected rows say why.

## 9. Left to the builder
- Exact visual treatment within the existing design language.
- Whether Sigma storage lives in `myhunts.py` or a new module.
- Windowed-list implementation details (row height, overscan).

## 10. Decisions settled after the builder check *(all Claude's calls)*

1. **Windows Security/System logsources.** The Sigma converter and taxonomy are extended to accept `logsource: {product: windows, service: security|system}` with field maps `EventID → winlog.event_id`, `TargetUserName → winlog.target_user`, `SubjectUserName → winlog.subject_user`, `LogonType → winlog.logon_type`, `ServiceName → winlog.service_name` (event kind `winlog`). This also lets the SigmaHQ build convert `rules/windows/builtin/security` and `.../system` rules it skips today; the bundle's converted count is expected to rise. Generation reverses the same map. For `registry`, generation emits `category: registry_set` when the detection matches `registry.value`, otherwise `registry_event`. Event kinds or fields with no Sigma equivalent (e.g. `wmi`, `process.name`, `file.name`, `registry.key`, `net.url`, `host.name`, `access.target_command_line`) produce no generated rule; the reason names the first such field. The round-trip test covers every generated rule.
2. **Duplicates in bulk import.**
   - Hunts: key = technique id + title (trimmed, case-insensitive), compared with stored mine hunts and with earlier items in the same import. **Replace** overwrites the whole stored hunt with the incoming one (all its platform queries). **Keep both** saves the incoming hunt as new with the title suffixed ` (2)`, ` (3)` …
   - Sigma: key = the rule's `id`; a rule without `id` is keyed by SHA-256 of its text with line endings normalised. **Replace** overwrites; **Keep both** stores it under a new storage id (the rule text is unchanged). A rule whose `id` equals a bundled SigmaHQ rule is ⚠️ "already bundled from SigmaHQ", default Skip.
   - YARA: key = rule name across all mine YARA. Only **Skip** and **Replace** are offered (YARA rule names must be unique for one ruleset).
   - Within one import, the later item is the duplicate of the earlier one.
3. **Large folders.** The preview table is windowed and accepts up to 5,000 items; above that the parse step stops with "Folder has N rule files; import at most 5,000 at a time (pick a sub-folder)". Licence for imported Sigma/YARA: the rule's own `license` field/meta if present, otherwise empty (shown as "not stated").
4. **Existing session-only "Import Sigma folder"** stays as it is (session cards, not saved, not in the Rules tab). Its menu label becomes `Try a Sigma folder (this session only)` and the Import window's Folder tab is the way to keep rules.
5. **Export flags.** SigmaHQ metadata rows (Rules tab and technique Sigma sections) are embedded only with `--with-sigma`, consistent with today's SigmaHQ cards. `--with-sigmahq-text` adds their text and implies `--with-sigma`. Generated and mine Sigma, curated and mine YARA are always embedded. All counts in the exported page (header, chips, tabs) are computed from what it embeds.
6. **Generated rule level:** curated technique YAML gains an optional `level` per detection (default `medium`); existing files are not back-filled.
