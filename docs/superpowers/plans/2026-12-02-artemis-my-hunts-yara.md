# Artemis — My Hunts and YARA Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let analysts save their own hunts (as pasted raw queries, or as "build once" detections compiled to all 12 platforms), and add YARA rules to techniques: curated rules, YARA Forge core bundled at build time, and the analyst's own.

**Architecture:**
- My hunts are per-user YAML files under a data dir, loaded as `source: "mine"` detections. Raw queries become cards only for their chosen targets.
- YARA rules are parsed from `.yar` text and mapped to techniques (metadata ids, then a keyword map), and served by `CardStore.yara()` independently of the platform.
- The UI gains an editor modal and a YARA section. The build script gains a YARA Forge step.

**Tech Stack:** Python 3.10–3.13, PyYAML, pytest, pywebview, PyInstaller, vanilla JS, optional `yara-python` (build-time validation only).

**Spec:** `docs/superpowers/specs/2026-12-02-my-hunts-and-yara-design.md`

## Global Constraints

- **UI text:** insert user and rule text via textContent only. No innerHTML with data.
- **Pasted queries:** stored and shown byte-for-byte, never altered. The card note is `Your query — not checked by Artemis`.
- **Data dir:** `%LOCALAPPDATA%\ArtemisThreatHunter`, or env `ARTEMIS_DATA_DIR` when set. Sub-folders `my-hunts\` (one YAML per technique) and `my-yara\` (one `.yar` per technique). Writes are atomic (temp file plus `os.replace`).
- **Sharing file:** `.artemis-hunts.yaml` with top-level `{format: artemis-hunts/1, hunts: [...], yara: [...]}`.
- **Pills:** `mine` cards get a green pill and the actions Edit, Duplicate and Delete. YARA source labels are `curated`, `yara-forge` and `mine`.
- **YARA card fields:**
  - mapping text: `ATT&CK id in rule`, `keyword '<k>'` or `curated`;
  - licence and author;
  - where to run: `KATA YARA scan task · yara CLI · Velociraptor · THOR`.
- **YARA empty states:**
  - for an id listed in `content/yara_not_applicable.yaml`: `YARA doesn't apply: this technique leaves no file or memory artifact to match`;
  - otherwise: `No YARA rules yet`.
- **Build:**
  - The YARA Forge URL is `https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip`.
  - The `noyara` option skips the step.
  - An offline `yara-forge-rules-core.zip` next to the script is used if present.
  - `pip install yara-python` is optional; on failure the build warns and skips validation.
- **Unchanged:** all Phase A constraints (honest "not collected", KATA 25-condition limit, offline runtime, labels).

## Review Focus

1. **Pasted query containing quotes, backslashes, `|` pipes, multi-line text and Unicode.** It is saved, reloaded and shown identically, and copy returns the exact text. Tests in Tasks 1 and 6.
2. **Corrupt or hand-edited My hunts file, or a duplicate `hunt_id`.** The app still starts, the error is listed in `payload.errors`, and the other hunts still load. Tests in Task 1.
3. **YARA file with multiple rules, `import "pe"`, private and global rules, and comments containing `rule` or braces.** Each rule is split correctly with the imports it needs, and a rule that references a private rule keeps its dependency or is marked not standalone. Tests in Task 3.
4. **A builder hunt that can't run on a platform** (field unmapped, `%` on AQL, more than 25 conditions on KATA). The preview shows the refusal, it saves fine, and the platform shows the reason. Tests in Tasks 2 and 6.
5. **Import of a file with hunts whose ids already exist.** The duplicate prompt allows keep both (new ids) or replace, and nothing is silently overwritten. Tests in Tasks 2 and 6.

---

### Task 1: My hunts storage and data model

**Files:**
- Create: `artemis/myhunts.py`.
- Modify: `artemis/library.py` (Detection fields), `artemis/compiler.py` (raw cards).
- Test: `tests/test_myhunts.py`.

**Interfaces (Produces):**
- `Detection` gains `raw_queries: dict[str, str] | None = None`, `hunt_id: str | None = None`, `created: str | None = None`, `modified: str | None = None`. `author` already exists.
- `data_dir() -> Path`: env `ARTEMIS_DATA_DIR`, else `%LOCALAPPDATA%\ArtemisThreatHunter`, else `~/.artemis-threat-hunter`. Creates `my-hunts/` and `my-yara/`.
- `Hunt` is the dict form persisted in YAML:
  - `hunt_id`, `technique_id`, `title`, `description`, `false_positives`, `author`, `created`, `modified`;
  - `mode`: `raw` | `build`;
  - for `raw`: `raw_queries: {target_id: text}`;
  - for `build`: `event` and `detection` (the existing Sigma-style block).
- `load_my_hunts(dirpath: Path, vocabulary: set[str], event_kinds: set[str]) -> tuple[list[Technique], list[str]]`. It returns Techniques with `source="mine"` detections. A bad file or a bad hunt goes into the errors list and the rest still loads. A duplicate `hunt_id` keeps the first and reports an error.
- `save_hunt(dirpath, hunt: dict) -> dict`:
  - validates: technique id format `^T\d{4}(\.\d{3})?$`; non-empty title; raw mode needs at least one non-empty query for a known target id; build mode needs `parse_detection_block` to succeed and only vocabulary fields;
  - assigns `hunt_id` (uuid4 hex) and `created` (UTC ISO with Z) if missing, and sets `modified`;
  - writes atomically;
  - returns the saved hunt.
- `delete_hunt(dirpath, hunt_id) -> bool`.
- `export_hunts(dirpath, out: Path) -> int` and `import_hunts(dirpath, src: Path, on_duplicate: "keep_both"|"replace"|"skip") -> dict` (returns `{"imported": n, "duplicates": [ids], "errors": [...]}`). In this task, `export_hunts` and `import_hunts` cover `hunts:` only; Task 4 extends both to the `yara:` key.
- compiler: for a Detection with `raw_queries`, `compile_card(det, tech_id, version)` returns:
  - a Card with `query = raw_queries[version.id]`, unchanged, and `notes = ["Your query — not checked by Artemis"]` when that target is present;
  - otherwise `None`. `compile_all`/`CardStore` skip `None`.
  - Card gains `hunt_id` and `mode`.

- [ ] **Step 1: Write failing tests.**
  - Round trip of a raw hunt whose text includes `"`, `\`, `|`, newlines and `é`: the loaded card query equals the input exactly.
  - Build hunt: compiles on `splunk_spl`.
  - A corrupt YAML file, and a file with a bad hunt next to a good one: errors are listed and the good hunt loads.
  - Duplicate `hunt_id` → error.
  - Validation errors for a bad technique id, an empty title, an unknown target, and an unknown field.
  - `delete_hunt`.
  - Export then import with `keep_both` (new ids), `replace` and `skip`.
  - `data_dir` honours `ARTEMIS_DATA_DIR`.
  - The atomic write leaves no `.tmp` files behind.
- [ ] **Step 2:** RED. **Step 3: Implement.** **Step 4:** GREEN, then the full suite.
- [ ] **Step 5: Commit** `feat: My hunts storage, raw-query cards and build hunts`.

### Task 2: My hunts in the store, payload and desktop API

**Files:** Modify `artemis/store.py`, `artemis/bundle.py`, `artemis/app.py`, `artemis/exporter.py` (include mine), `artemis/__main__.py`. Test: `tests/test_store.py`, `tests/test_app.py`, `tests/test_bundle.py`.

**Interfaces:**
- `build_payload(..., my_dir: Path | None = None)` merges `load_my_hunts(my_dir / "my-hunts")` after curated, bundle and session Sigma.
  - My-hunts errors go to `payload["errors"]`.
  - `coverage[target][tech]` gains `"mine": n`.
  - `payload["app"]["data_dir"] = str(my_dir)` when given.
- The desktop path passes `data_dir()`. Tests pass a tmp dir.
- `Api` gains:
  - `save_hunt(hunt: dict) -> dict` → `{"payload": ...}` or `{"error": msg}`;
  - `delete_hunt(hunt_id: str) -> dict` → same shapes;
  - `preview_hunt(hunt: dict, target_id: str) -> dict` → `{"query": str|None, "unavailable_reason": str|None, "notes": [...]}` or `{"error"}`, with no save;
  - `export_hunts() -> dict` → a save dialog, then `{"path", "count"}` / `{"cancelled": True}` / `{"error"}`;
  - `import_hunts(on_duplicate: str) -> dict` → an open dialog, then `{"payload", "imported", "duplicates"}` / `{"cancelled"}` / `{"error"}`;
  - `open_data_folder() -> dict` → `os.startfile` on Windows, `{"ok": True}`, or `{"error"}`.
  - Every mutating call rebuilds the store.

- [ ] **Step 1: Write failing tests.**
  - `save_hunt` returns a payload whose `coverage` has `mine == 1`, and `get_cards` returns the mine card with `hunt_id`.
  - `preview_hunt` for a build hunt with a `%` value on `qradar_aql` gives `unavailable_reason` containing `%`, and on `splunk_spl` gives a query.
  - `delete_hunt` drops the hunt from coverage.
  - Import with duplicates using `keep_both` → 2 hunts.
  - The exported HTML contains the mine card text.
  - A corrupt my-hunts file → errors list, and the app payload still builds.
- [ ] **Steps 2–4:** RED, then implement, then GREEN and the full suite.
- [ ] **Step 5: Commit** `feat: My hunts API, coverage and export`.

### Task 3: YARA parser, mapper and bundle builder

**Files:**
- Create: `artemis/yara.py`, `content/yara_attack_map.yaml`, `content/yara_not_applicable.yaml`, and `tests/fixtures/yara/*.yar` (multi-rule, imports, private and global rules, tricky comments).
- Modify: `artemis/__main__.py` (`--build-yara-bundle`), `.gitignore` (`content/yara_bundle.json`).
- Test: `tests/test_yara.py`.

**Interfaces:**
- `parse_yara(text: str, source: str, default_license: str | None = None) -> tuple[list[YaraRule], list[str]]`.
  - A tokenizer-level splitter that respects strings, regexes, hex strings and comments.
  - Each rule's `text` is prefixed by the `import` lines of its file that it actually needs (or all of the file's imports, which is safer).
  - Private and global rules are kept. A rule whose condition references another rule name gets `depends_on` and its text is prepended with the dependency's text.
  - Errors are returned, never raised.
- `@dataclass YaraRule(rule_id, name, text, source, author, license, reference, tags: list, meta: dict, techniques: list[str], mapping: str | None, compiled_ok: bool | None)`, where `rule_id` = meta `id`/`uuid` or a sha1 of the text.
- `map_rule(rule, keyword_map: dict[str, list[str]], catalog_ids: set | None) -> None` sets `techniques` and `mapping`:
  1. Ids from meta keys (case-insensitive) `mitre`, `mitre_att`, `mitre_attack`, `attack`, `technique`, `attack_id`, plus tags matching `T\d{4}([._]\d{3})?`, normalised to `T1234.001`. Mapping is `ATT&CK id in rule`.
  2. Else the first keyword map hit on lower-cased name + tags + `description`. Mapping is `keyword '<k>'`.
  3. Else unmapped.
  4. With `catalog_ids`, ids are filtered to the catalog; a sub-technique falls back to its parent.
- `validate_structure(rule) -> str | None` is an offline sanity check: braces and a condition present, `$identifiers` in the condition defined in strings, hex strings well formed. `compile_check(rules) -> None` sets `compiled_ok` when `yara` (yara-python) imports, else leaves `None`.
- `build_yara_bundle(yar_files: list[Path], keyword_map_path, catalog_ids, license_hint) -> dict` returns `{"generated", "rule_count", "mapped_count", "rules": [...], "dropped": [[name, reason]]}`. It drops rules that fail `compile_check` (when available) or `validate_structure`.
- `load_yara_bundle(path) -> list[YaraRule]` returns `[]` when the file is missing or corrupt.
- CLI: `--build-yara-bundle OUT YAR_FILE [YAR_FILE ...]` prints `rules N, mapped M, dropped D`.
- `yara_attack_map.yaml` holds keyword → list of technique ids. It covers at least: mimikatz, lsass, procdump, nanodump, rubeus, kerberoast, sharphound, bloodhound, adfind, cobaltstrike, beacon, sliver, metasploit, meterpreter, webshell, chopper, godzilla, behinder, ransom, ransomware, lockbit, conti, ryuk, rclone, megasync, ngrok, chisel, plink, anydesk, atera, screenconnect, teamviewer, psexec, impacket, wmiexec, powershell_encoded, hta, vbs_dropper, lnk, macro, packer, upx, obfusc, keylogger, screenshot, clipboard, credential, browser_password, sam_dump, ntds, dcsync, uac_bypass, process_hollowing, injection, shellcode, dll_sideload, persistence_runkey, scheduled_task, wmi_persistence.
- `yara_not_applicable.yaml` lists behaviour-only technique ids from the curated set and the catalog. Examples: T1016, T1018, T1033, T1049, T1069.002, T1087.002, T1135, T1201, T1482, T1518.001, T1529, T1531, T1489, T1110.003, T1021.001, T1021.002, T1021.006, T1550.002, T1558.003, T1003.006, T1070.001, T1562.004, T1562.002, T1112, T1484.001, T1098, T1136.001, T1136.002, T1078. Each entry carries a one-line reason.

- [ ] **Step 1: Write failing tests.**
  - The fixture with 3 rules (one with `import "pe"`, one private, and one global that references the private rule) parses into 3 rules with correct names and imports, and the dependent rule's text includes the private rule's text.
  - Comments and strings containing `rule {` don't split.
  - Meta `mitre_attack = "T1003.001"` gives mapping `ATT&CK id in rule`.
  - Tag `T1059_001` gives T1059.001.
  - Keyword `mimikatz` in the name gives T1003.001 with mapping `keyword 'mimikatz'`.
  - Unmapped rules are counted.
  - A catalog parent fallback works.
  - `validate_structure` flags an undefined `$x`.
  - Round trip of `build_yara_bundle` / `load_yara_bundle`.
  - A corrupt bundle gives `[]`.
  - The CLI prints counts.
- [ ] **Steps 2–4:** RED, then implement, then GREEN and the full suite.
- [ ] **Step 5: Commit** `feat: YARA parser, ATT&CK mapper and bundle builder`.

### Task 4: Curated YARA rules, My YARA, and YARA in the store and API

**Files:**
- Create: `content/yara/curated/*.yar` (about 25 rules in several files by theme).
- Modify: `artemis/store.py`, `artemis/bundle.py`, `artemis/myhunts.py` (my-yara), `artemis/app.py`.
- Test: `tests/test_yara_content.py`, `tests/test_store.py`, `tests/test_app.py`.

**Interfaces:**
- Curated rules:
  - each has `meta:` keys `author = "Artemis"`, `description`, `mitre_attack = "<id>"` (comma-separated if several), `license = "DRL 1.1"` and `reference`;
  - each is meaningful and specific: no single-string rules on common words, and a filesize bound where relevant.
  - Targets: T1505.003 (ASPX/PHP/JSP shells), T1486 (ransom note text), T1003.001 (MDMP header + lsass; mimikatz strings), T1558.003 and T1550.002 (Rubeus strings), T1059.001 (encoded PowerShell in .ps1/.bat), T1218.005 (HTA with ActiveX shell), T1059.005 (VBS dropper), T1204.002 (Office macro auto-exec + shell), T1547.009 (LNK launching PowerShell/cmd), T1027.010 (heavy char-code/obfuscation), T1105 (certutil/bitsadmin download cradles inside scripts), T1572 (ngrok/chisel binaries), T1219 (RMM tool installers), T1567.002 (rclone config with cloud remotes), T1560.001 (staging archive names), T1003.003 (ntdsutil IFM output / ntds.dit header), T1055 (common injection API sets in small PE), T1546.010 (AppInit payload DLL traits, low confidence, stated), T1197 (BITS job script), T1127.001 (MSBuild inline task XML), T1218.010 (scriptlet .sct with ActiveX), T1220 (XSL with msxsl:script).
- `CardStore` gains `yara(technique_id) -> list[dict]`, where each dict has `rule_id`, `name`, `text`, `source`, `author`, `license`, `reference`, `mapping`, `compiled_ok` and `techniques`. The payload gains:
  - `yara_coverage: {tech: n}`;
  - `yara_not_applicable: {tech: reason}`;
  - `yara_bundle: {rule_count, mapped_count, generated} | null`.
- My YARA:
  - `save_yara(dirpath, technique_id, text, title) -> dict` parses with `parse_yara`, rejects text without at least one rule, and stores in `my-yara/<tech>.yar` (appending, de-duplicated by rule name).
  - `delete_yara(dirpath, technique_id, rule_name) -> bool`.
  - `export_hunts` and `import_hunts` also carry the `yara:` key.
- `Api` gains `get_yara(tech) -> list | {"error"}`, `save_yara(tech, text) -> {"payload"} | {"error"}` and `delete_yara(tech, name) -> {"payload"} | {"error"}`.

- [ ] **Step 1: Write failing tests.**
  - Every curated `.yar` parses, passes `validate_structure`, has the required meta, and maps to catalog-format ids.
  - With yara-python importable (skip otherwise), every rule compiles.
  - Store: `yara("T1505.003")` contains curated rules.
  - `yara_not_applicable` includes T1016.
  - `save_yara` and `delete_yara` round trip, including the payload `yara_coverage`.
  - Export and import include YARA.
- [ ] **Steps 2–4:** RED, then implement, then GREEN and the full suite.
- [ ] **Step 5: Commit** `feat: curated YARA rules, My YARA and YARA API`.

### Task 5: UI — hunt editor, mine cards, YARA section

**Files:** Modify `artemis/ui/index.html`, `style.css`, `app.js`. Test: `tests/test_exporter.py`, plus a Playwright check (throwaway script under /tmp).

**Behaviour:**
- **Technique toolbar:** `Add hunt` (desktop only, hidden when there is no API).
- **Editor modal:**
  - Tabs: `Paste query` | `Build once`.
  - Fields: Title, Description, False positives.
  - **Paste tab:** platform checkboxes grouped Kaspersky EDR / SIEM, and one monospace textarea per checked platform, with the dialect badge.
  - **Build tab:**
    - an event kind select (vocabulary kinds);
    - a condition rows list: field select (vocabulary fields), operator select (equals / contains / starts with / ends with), and a values chip input (Enter adds a value; values are ORed);
    - an `Add condition` control, and an `Exclusions` list with the same row shape;
    - a live preview pane showing the query or the refusal for the currently selected header platform. It calls `api.preview_hunt`, debounced at 250 ms.
  - Save: inline validation errors, then `api.save_hunt` re-renders with the new payload and keeps the selection.
  - Esc and Cancel close the modal. Focus is trapped inside it, and it has ARIA dialog roles.
- **Mine cards:**
  - a green `mine` pill;
  - menu actions Edit (opens the editor prefilled), Duplicate (opens it as a new hunt) and Delete (confirm in place, no browser dialog);
  - the raw note `Your query — not checked by Artemis`.
- **YARA section** under the cards:
  - a header `YARA` with a count, and `Add YARA` in desktop mode, which opens a modal with a single textarea and Save;
  - YARA cards show:
    - the rule name, a source pill (`curated` blue / `yara-forge` amber / `mine` green), the licence, the author and the mapping text;
    - a highlighted rule body (keywords, strings, hex, regex, `$vars`, comments; text nodes only);
    - Copy, and Save `.yar` (through `api.save_text` or a Blob);
    - the line `Run with: KATA YARA scan task · yara CLI · Velociraptor · THOR`;
  - empty states as in Global Constraints.
- **Chips:** All, Has queries, Curated, Mine, Has YARA, No queries, with counts.
- **Header summary:** adds `· <n> mine · <m> with YARA`.
- **Settings (gear) menu:** `Export my hunts`, `Import hunts…` (asks Keep both / Replace / Skip), `Open data folder`.
- **About:** YARA Forge credit (rule count, generated date, "licences per rule").
- **Hunt sheet:** adds the mine and YARA sections.
- **Exported HTML:** mine and YARA cards are read-only, and the Add buttons and gear menu are hidden.

- [ ] **Step 1: Write failing exporter tests:** the HTML contains `Add hunt`, `YARA`, and the mine-pill CSS class names.
- [ ] **Step 2:** RED. **Step 3: Implement**, then run `node --check`.
- [ ] **Step 4: Playwright** with a mocked API that keeps state in JS (save, preview, delete, export and import mocks). Screenshots at 1280×800 and 1024×768 for: the editor on both tabs with the live preview, a mine raw card, a YARA section with three source kinds, the not-applicable empty state, and the gear menu.
  - Look at every screenshot and polish it.
  - Assertions: the pasted text round trips byte-exact via copy, an XSS string in the title and the YARA rule renders as text, and keyboard operation (tab, Enter, Esc) works in the modal.
- [ ] **Step 5:** Run the full suite, then **commit** `feat: hunt editor, mine cards and YARA section`.

### Task 6: Build script YARA Forge step, NOTICE and README

**Files:** Modify `build_windows.bat` (CRLF), `NOTICE`, `README.md`. Test: `tests/test_launcher.py`.

**Behaviour:** a new step after Sigma, `[6/10] Downloading YARA Forge core rules ...` (renumber all steps to /10).
- Skip with the `noyara` option.
- Use the offline `yara-forge-rules-core.zip` next to the script if present.
- Otherwise download with `curl.exe` (same flags as Sigma), with the PowerShell fallback and `-TimeoutSec 900`.
- `tar.exe -xf` into `build\yara`, then find the `.yar` files with `for /r`.
- `pip install yara-python --quiet`. On failure, print a WARNING that validation is skipped and continue.
- Then `[7/10] Building the YARA bundle ...` runs `--build-yara-bundle content\yara_bundle.json <the .yar files>` and moves nothing.
- Any failure → WARNING and continue.
- **README:** a My hunts section (where they're stored, sharing, raw vs build), a YARA section (sources, mapping transparency, licences, where to run), and the build options (`noyara`, offline zip).
- **NOTICE:** YARA Forge (per-rule licences, including Elastic License 2.0 for Elastic rules; local use).

- [ ] **Step 1: Write failing tests:** the bat contains the URL, `noyara`, `yara-forge-rules-core.zip`, `--build-yara-bundle`, `[10/10]`, `yara-python`; the file is CRLF; `content/yara_bundle.json` is git-ignored; NOTICE mentions YARA Forge.
- [ ] **Steps 2–4:** RED, then implement, then GREEN.
- [ ] **Step 5: Commit** `build: YARA Forge download, yara-python validation; docs`.

### Task 7: Final verification

- [ ] Run `pytest -q` and expect all tests to pass.
- [ ] Export the HTML with curated YARA and a fixture YARA bundle, and repeat the Task 5 Playwright checks.
- [ ] Rebuild `Artemis-Threat-Hunter.zip`.
