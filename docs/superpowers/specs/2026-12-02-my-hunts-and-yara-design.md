# Artemis Threat Hunter — My Hunts and YARA — Design

Date: 2026-12-02
Status: Approved by the user ("do it the right way", 2026-12-02); every decision below is Claude's call
Builds on: `docs/superpowers/specs/2026-12-02-siem-targets-and-full-catalog-design.md` (Phase A)

## 1. Intent

1. **My hunts.** Analysts write their own hunts and want to keep them in Artemis, attached to an ATT&CK technique, next to the curated and Sigma cards. Today the only way is to hand-write YAML beside the exe.
2. **YARA for every technique.** Besides hunting queries, each technique gets YARA rules wherever a file or memory artifact exists to match. For purely behavioural techniques, the app says honestly that YARA does not apply.

These are two features in one release: they share the "add your own" path, and analysts can save their own YARA rules too.

## 2. Goals

### My hunts
- On any technique, the **Add hunt** button opens an editor with two modes:
  - **Paste a query.** Raw text for one or more chosen platforms, stored exactly as typed. This is what analysts use most: they already have a working query from their console.
  - **Build once, all platforms.** A structured builder:
    - one event kind;
    - one or more conditions (field from the vocabulary, operator eq/contains/startswith/endswith, one or more values, ORed);
    - all conditions ANDed;
    - optional exclusions (NOT).
    - Artemis compiles it to all 12 platforms with the existing engine, with the same "not collected" and refusal honesty as curated content, and shows a live preview of the query for the selected platform.
- Every saved hunt has: title, technique, description, false-positive note, author (defaults to the Windows user name), created and modified dates.
- **Cards** are labelled `mine` (green pill), with Edit, Duplicate and Delete. The coverage dots, meters and filters count `mine` like curated hunts, plus a new **Mine** filter chip.
- **Storage:** one YAML file per technique in `%LOCALAPPDATA%\ArtemisThreatHunter\my-hunts\`, so hunts survive app upgrades and rebuilds. A Settings entry shows the folder and can open it in Explorer.
- **Sharing:**
  - **Export my hunts** writes a single `.artemis-hunts.yaml` file.
  - **Import** merges hunts from such a file, with a duplicate prompt (keep both or replace). This lets a team pass hunts around.
- Raw (pasted) queries are never altered or validated, and the card says "Your query — not checked by Artemis".

### YARA
- The technique detail gets a **YARA** section below the queries. It is the same on every platform, because YARA doesn't depend on the platform. Each YARA card shows:
  - the rule name and an engine-neutral syntax-highlighted rule;
  - Copy, and Save `.yar`;
  - the source (curated, YARA Forge, or mine), author and licence;
  - how the rule was mapped to this technique;
  - "where to run it": a KATA YARA scan task, the `yara` CLI, Velociraptor, or THOR.
- **Curated YARA:** about 25 hand-written, high-quality rules for the curated techniques that leave artifacts. Examples:
  - web shells (ASPX, PHP, JSP);
  - ransom notes;
  - LSASS minidumps;
  - Mimikatz and Rubeus strings;
  - encoded PowerShell in script files;
  - HTA and VBS droppers;
  - `.lnk` files launching PowerShell;
  - credential-dumping tool output;
  - archived exfiltration staging;
  - BITS job tooling;
  - AppInit DLL payload traits;
  - tunnelling tools (ngrok, chisel, plink);
  - RMM tools.
- **Bundled community YARA:** the build downloads the YARA Forge **core** package, the vetted, quality-filtered public rule set released weekly. The package header carries licence information, and each rule keeps its own licence and author in its metadata.
  - Rules with the Elastic License 2.0 are kept for local use and shown with their licence. The app is local, not an online service.
- **Mapping YARA to ATT&CK.** Most community rules carry no ATT&CK ids, so mapping happens in order:
  1. explicit ids in rule metadata (`mitre`, `attack`, `technique`, `mitre_att`, …), or in tags such as `T1003_001`;
  2. a curated keyword map (`content/yara_attack_map.yaml`) from tool and family names in the rule name, tags or description to techniques. Examples: mimikatz → T1003.001; webshell → T1505.003; ransom/ransomware notes → T1486; CobaltStrike/beacon → T1071.001 and T1055; rubeus/kerberoast → T1558.003; adfind → T1087.002 and T1482; sharphound/bloodhound → T1087.002 and T1069.002; rclone → T1567.002; ngrok/chisel → T1572; anydesk/atera/screenconnect → T1219; packer/obfuscator traits → T1027;
  3. otherwise the rule is unmapped. It isn't shown under any technique, but it is counted in About.
  - Every mapped card says how it was mapped: "ATT&CK id in rule" or "keyword 'mimikatz'".
- **Not applicable:** a technique with no YARA rules shows "YARA doesn't apply: this technique leaves no file or memory artifact to match". This applies when the technique is in a curated list of behaviour-only techniques. Otherwise it shows "No YARA rules yet".
- **Validation:** when `yara-python` is available at build time, the build script installs it and compiles every rule. Rules that fail to compile are dropped and listed in the build output. The curated rules are compile-tested in the test suite when `yara-python` is installed; otherwise a structural check runs.
- **Coverage:** the coverage summary and the About panel show YARA counts. A **Has YARA** filter chip is added.

## 3. Non-goals

- Running YARA scans from Artemis, and connecting to KATA or the SIEMs.
- Writing YARA for behaviour-only techniques.
- Multi-user or server sync of My hunts (sharing is by file).
- A visual builder for YARA (analysts paste or type YARA text).

## 4. Anti-goals

- Altering a pasted query silently.
- Presenting a YARA rule under a technique without saying how it was mapped.
- Shipping a YARA rule that doesn't compile when the build could check it.
- Losing My hunts on upgrade or rebuild.
- Inserting any user or rule text into the UI as HTML. The textContent-only rule still applies.

## 5. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | My hunts as YAML hand-edited beside the exe (today) | No UI; error-prone |
| **B** | **In-app editor with two modes (paste raw / build once), stored per user** (chosen) | Covers both quick saves and portable hunts; more UI work |
| C | Builder only | Can't save the exact query an analyst already proved in their console |

| | YARA source | Trade-off |
|---|---|---|
| A | Hand-written only | Highest quality, small coverage |
| B | YARA Forge only | Broad, but little ATT&CK mapping |
| **C** | **Curated + YARA Forge core with transparent mapping, plus My YARA** (chosen) | Breadth with honest provenance |

## 6. Design

### 6.1 Data
- **Hunt:**
  - `Detection` gains `source: "mine"`, `raw_queries: dict[target_id, str] | None`, `author`, `created`, `modified` and `hunt_id` (UUID).
  - A raw-only hunt has `ast=None` and `event=None`.
  - Raw queries compile to a card only for their chosen targets. Other targets get no card from that hunt (it doesn't count as "not collected").
- **YaraRule:** `rule_id`, `name`, `text`, `source` (`curated` | `yara-forge` | `mine`), `author`, `license`, `reference`, `techniques` (list), `mapping` ("id in rule" | "keyword '<k>'" | "curated"), and `compiled_ok` (bool or None).
- **Files:**
  - `content/yara/curated/*.yar` holds curated rules, with `meta: mitre_attack = "T1505.003"`.
  - `content/yara_attack_map.yaml` holds the keyword map.
  - `content/yara_not_applicable.yaml` lists behaviour-only technique ids.
  - `content/yara_bundle.json` is generated at build time and git-ignored.
- **My data:**
  - `%LOCALAPPDATA%\ArtemisThreatHunter\my-hunts\<technique>.yaml` and `...\my-yara\<technique>.yar`.
  - The data dir is overridable with the env var `ARTEMIS_DATA_DIR`, for tests and portable use.

### 6.2 Engine
- `artemis/myhunts.py` handles load, save, delete, export and import (with validation and atomic writes).
- `artemis/yara.py` contains:
  - a parser that splits a `.yar` file into rules, reads `meta`, `tags`, name and `import`s, and keeps each rule's text plus the imports it needs;
  - the mapper;
  - a bundle builder (`--build-yara-bundle OUT YAR_FILE…`);
  - optional compile with `yara-python`.
- `CardStore` gains `yara(technique_id) -> list[dict]` and per-target coverage fields `mine` and `yara` (the YARA count is the same on every target).
- The pywebview `Api` gains:
  - `save_hunt`, `delete_hunt`, `preview_hunt` (compile a builder hunt for a target without saving), `export_hunts`, `import_hunts`;
  - `save_yara`, `delete_yara`;
  - `open_data_folder`.
  - Each returns the new payload where the coverage changes.

### 6.3 UI
- Technique detail gains an **Add hunt** button in the toolbar, a **YARA** section, and **Add YARA** in that section.
- The editor is a modal with tabs **Paste query** | **Build once**:
  - title, description, false-positive note;
  - **Paste:** a platform multi-select and one textarea per selected platform;
  - **Build:** event kind select, a condition list, an exclusion list, and a live preview pane for the platform currently selected, showing either the query or its refusal reason;
  - **Save** and **Cancel**, with validation messages inline.
- **Header:** the coverage summary gains the Mine and YARA counts. The chips are All, Has queries, Curated, Mine, Has YARA, No queries.
- **Settings menu:** Export my hunts, Import hunts, Open data folder.
- **Exported HTML** includes My hunts and YARA, and is read-only there (no editor).

### 6.4 Build
- `build_windows.bat` gains a step, "Downloading YARA Forge core":
  - it uses `curl.exe` (with the PowerShell fallback) on `https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip`, then `tar.exe` to extract it;
  - `pip install yara-python` (optional; on failure, warn and skip validation);
  - `--build-yara-bundle`;
  - the `noyara` option skips it;
  - an offline `yara-forge-rules-core.zip` next to the script is used if present.
  - The steps are renumbered accordingly.
- NOTICE and About credit YARA Forge and per-rule licences.

## 7. Risks
- The keyword mapping can mis-attribute a rule. Every card states its mapping, and the map is a data file the SOC can edit.
- Elastic License 2.0 rules in YARA Forge: fine for local use, and stated on the card.
- The YARA Forge download URL or package layout may change: the step warns and continues without the bundle.
