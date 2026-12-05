# Artemis — KEDR Expert 8.0, Sigma/YARA platform views, sidebar overlap — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the sidebar overlap, add Sigma and YARA as views in the platform menu, and make KEDR Expert 8.0 a supported query platform built from Kaspersky's 8.0 on-prem documentation.

**Architecture:** CSS/JS fix for the sidebar; a client-side `view` state (platform | sigma | yara) that the summary, chips, technique rows and detail renderers branch on; a researched reference file for the KEDR 8.0 event model, then a `kedr8` SQL dialect and a SIEM-style target YAML compiled through the existing compiler.

**Tech Stack:** Python 3.10–3.13, PyYAML, pytest, pywebview, vanilla JS, Playwright (dev checks only).

**Spec:** `docs/superpowers/specs/2026-12-05-kedr8-rule-views-design.md` (§9 is binding).

## Global Constraints
- UI text via textContent only; no alert/confirm/prompt; byte-exact user text.
- Sizes from the Task-6 scale variables (`--fs-*`, `--sp-*`, `--u`); no new fixed px font sizes; layout classes `html.narrow` / `html.stack`.
- Fits 1366×768@125 % through 3840×2160 with no horizontal scroll.
- Honest "not collected": no invented KEDR 8.0 field or `EventType` value; every value cited to a help page ID.
- KEDR 8.0 statement: `SELECT * FROM \`events\` WHERE <event filter> AND (<conditions>)`; ClickHouse escaping (§9.2); caveat text exactly: `Escaping follows ClickHouse SQL rules (KEDR Expert 8.0 runs on OSMP/KUMA); check one query in your console.`
- Rule-view menu entries: group **Rules**; `Sigma` (badge `SIGMA`, subtitle `<n> techniques with Sigma rules`), `YARA` (badge `YARA`, subtitle `<n> techniques with YARA rules`).
- Api never raises; atomic writes; offline runtime; bat CRLF.

## Review Focus
1. Sidebar text overflowing into the detail pane on any platform label, zoom 80–150 %, or count size (5-digit numbers). Test in Task 1.
2. Rule view active while using the hunt editor / Rules library / Import: they must keep using the last real platform. Test in Task 2.
3. KEDR 8.0 values with `\`, `%`, `_`, `'`, leading/trailing spaces, Unicode — escaped, never widened. Test in Task 4.
4. Event kinds spanning several 8.0 event types (`EventType IN (...)`) and kinds with no documented type (unmapped). Test in Task 4.
5. Exported HTML: rule views present and read-only, KEDR 8.0 cards present, counts consistent. Test in Tasks 2 and 4.

---

### Task 1: Sidebar overlap
**Files:** `artemis/ui/style.css`, `artemis/ui/app.js` (if markup needs a wrapper), `tests/test_ui_layout.py` (new; Playwright, skipped when Playwright isn't installed).
- [ ] Failing test: for every platform id (and later the rule views), at 1366×768@1.25, 1920×1080, 3840×2160, 1024×768 and zoom 1.5 at 1366×768@1.25: every element inside the sidebar has `right <= sidebar.right + 0.5` and the summary block doesn't intersect `#detail` header; include a target whose label is the longest (`KEDR Expert 8.0 (on-prem)`) and counts ≥ 10,000.
- [ ] Fix per spec §6 (min-width 0, wrapping text spans, nowrap numbers, sidebar overflow backstop). Screenshot the KEDR 8.0 case before/after.
- [ ] `node --check`, full suite, commit `fix: sidebar text never overflows into the detail pane`.

### Task 2: Sigma and YARA views in the platform menu
**Files:** `artemis/ui/app.js`, `artemis/ui/style.css`, `artemis/ui/index.html`, `tests/test_exporter.py`, `tests/test_ui_layout.py`.
- [ ] Failing exporter test: the exported page contains the `Rules` group strings and both entries' subtitles.
- [ ] Implement per spec §2.2 and §9.5/§9.7: menu group, view state persisted (setting key `view` via the existing settings path on desktop, localStorage in export), summary/chips/rows/detail branching, Copy all and Export hunt sheet per view, picker button label, `state.version` unchanged for other consumers.
- [ ] Playwright (real Api shapes): switch Platform → Sigma → YARA → platform; hunt editor opened from the Sigma view previews on the last real platform; Rules library "Converts on" uses the last real platform; reload restores the view; exported page read-only; extend Task 1's overflow test to both views; screenshots at the 4 sizes.
- [ ] Full suite, commit `feat: Sigma and YARA views in the platform menu`.

### Task 3: KEDR Expert 8.0 reference (research)
**Files:** `content/kedr8_reference.yaml` (new), `tests/test_kedr8_reference.py` (new).
- [ ] Fetch the KEDR Expert on-prem 8.0 help pages (event data model 314487 and every per-type page listed there; SQL page 264300; builder page 264286) with WebFetch, reading long pages in parts with `offset`. Record per event type: page id, exact `EventType` value (only if stated), fields `{name, type}`; and the SQL facts (operators, escaping examples). Mark anything not stated as absent.
- [ ] Test: the YAML loads; every event type has a `page` id; no `EventType` value without a page id; fields used by Task 4's target exist here.
- [ ] Commit `docs: KEDR Expert 8.0 event model reference from the 8.0 help`.

### Task 4: `kedr8` dialect and target
**Files:** `artemis/dialects.py`, `content/versions/kedr_8_0.yaml`, `artemis/versions.py` / `artemis/compiler.py` only if the SIEM path needs list event filters, tests `tests/test_dialects.py`, `tests/test_compiler.py`, `tests/test_versions.py`, README.
- [ ] Failing tests: dialect renders eq/contains/startswith/endswith via `ILIKE` with `%`, NOT, nested AND/OR, `IN`; escaping of `\ ' % _` (§9.2); Unicode and edge whitespace kept; a kind mapped to several values renders `EventType IN (...)`; an unmapped kind → "not collected on KEDR Expert 8.0"; every curated detection compiles or refuses with a reason (no exceptions); card carries the caveat note.
- [ ] Target YAML per spec §2.3 and §9 using only fields/values from `content/kedr8_reference.yaml` (comment each mapping with its page id); `supported: true`, `status: docs-only`, `group: kaspersky`, query_template per §9.3.
- [ ] Coverage report in the commit message (techniques with queries on KEDR 8.0).
- [ ] README version-support table and NOTICE note if needed; full suite; commit `feat: KEDR Expert 8.0 queries (docs-only)`.

### Task 5: Final verification
- [ ] Full suite (also with a populated `ARTEMIS_DATA_DIR`); exported HTML with rule views and KEDR 8.0 cards; Playwright overflow test across all platforms + views; rebuild `Artemis-Threat-Hunter.zip`.
