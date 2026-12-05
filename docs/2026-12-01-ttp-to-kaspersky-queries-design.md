# TTP → Kaspersky EDR Hunting Query Tool — Design

Date: 2026-12-01
Status: Approved by user, 2026-12-01

## 1. Intent

A desktop tool for SOC analysts running Kaspersky on-prem EDR. The analyst picks
their **product version** and a **MITRE ATT&CK technique** and gets ready-to-paste
threat hunting queries that work on that exact version. It is a companion to
Argus (the Kaspersky EDR raw-log explorer): this tool says *what to look for*,
Argus helps explore *what came back*.

Primary use (assumed, not confirmed): ad-hoc hunting by analysts. So each technique
yields several targeted queries, each with a short false-positive note, rather
than one broad query.

## 2. Goals

- Version dropdown covering all on-prem deployments with EDR:
  KATA 5.0, 5.1, 6.0, 6.1, 7.0, 7.1, and KEDR Expert 8.0 (on-prem).
- Technique picker: search by ID (T1053.005) or name ("scheduled task"),
  browsable by tactic.
- For each technique + version: one or more queries in that version's syntax,
  with a copy button, a description, a false-positive note, and a trust label.
- **Hybrid content** (agreed):
  - Phase 1: curated library of hand-written detections (accurate, low noise).
  - Phase 2: Sigma import from a local SigmaHQ folder, auto-converted, labelled
    `auto-converted` so analysts know to review before trusting.
- Ships as a **Windows executable**; works fully offline.

## 3. Non-goals

- Running queries against KATA/KEDR (no API connection) — copy/paste only.
- Building IOA/TAA or KUMA correlation rules (possible later).
- Cloud KEDR Expert, KUMA, or non-Kaspersky SIEMs.
- Linux/macOS endpoint techniques in Phase 1 (Windows first).

## 4. Anti-goals (failure even if it "works")

- Emitting a query that looks valid but silently fails or matches nothing
  on the chosen version. If a technique can't be expressed on a version
  (field not collected, operator not supported), the tool must say so
  explicitly instead of producing a degraded query.
- Hiding where a query came from. Curated vs auto-converted must always be visible.
- Needing internet or admin rights to run.

## 5. Constraints

- Each version's field names and grammar differ; KEDR 8.0 uses a new event data
  model and search syntax. Field maps come from Kaspersky's public docs until
  validated against real events, and each version carries a
  `verified` / `docs-only` status shown in the UI.
- Locked-down SOC workstations: single .exe, no install, no network.
- The build environment here is Linux; a Windows .exe must be produced on Windows
  (PyInstaller cannot cross-compile). Deliverable = source + one-command build script.

## 6. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Hand-built technique library compiled per version | Accurate, low noise; coverage grows slowly |
| B | Sigma import only, converted per version | Huge coverage day one; many rules assume Sysmon/Windows Event Log fields and map badly or not at all |
| **C** | **Hybrid (chosen)**: Sigma-style YAML as the internal format; curated set first, Sigma import second, every query labelled | Best of both; slightly more work up front on the shared format |

Chosen: **C**, by the user. KATA 7.0+ can create IOA rules from Sigma YAML, so
Sigma-style YAML is a natural internal format.

## 7. Design

### 7.1 Architecture

```
techniques/       curated YAML detections (Sigma-style, generic field names)
sigma_import/     user-supplied SigmaHQ rules folder (Phase 2)
        │
        ▼
  Parser → Detection AST (field, operator, value, and/or/not)
        │
        ▼
  Field map (per version)  generic field → version field, or UNSUPPORTED
        │
        ▼
  Emitter (per version)    AST → query string in that version's syntax
        │
        ▼
  GUI: [Version ▾] [Technique search] → query cards (copy, notes, trust label)
```

- **Generic field names** (e.g. `process.image`, `process.command_line`,
  `parent.image`, `file.path`, `registry.key`, `net.dst_ip`) decouple detections
  from versions.
- **Field maps** are data files (`versions/kata_7_1.yaml` etc.), not code,
  so a new version or a corrected field is a data edit.
- **Emitters**: one per syntax family. Expected families: KATA builder/source-code
  syntax (5.0–7.1, with per-version field differences) and KEDR 8.0's new syntax.
  Exact grouping confirmed during the syntax research step.
- **Sigma converter** (Phase 2): in-house, supports the common Sigma subset
  (selections, `contains|startswith|endswith|re` modifiers, `and/or/not`,
  `1 of`/`all of`). Unsupported constructs → rule marked unconvertible with the reason.
  A Sigma taxonomy → generic-field map handles the Sysmon/Windows field names.

### 7.2 Curated library (Phase 1)

- About 30 high-value Windows techniques to start, weighted to what's common
  in intrusions: e.g. T1059.001 PowerShell, T1053.005 Scheduled Task,
  T1543.003 Windows Service, T1547.001 Run Keys, T1003.001 LSASS access,
  T1218.x LOLBins (rundll32, regsvr32, mshta), T1047 WMI, T1021.002 SMB/Admin shares,
  T1105 Ingress Tool Transfer, T1070.001 Clear Event Logs, T1136 Create Account,
  T1562.001 Disable Security Tools, T1569.002 Service Execution, T1112 Modify Registry.
- Each entry: technique ID, tactic, title, 1–N detections, each with description,
  false-positive note, data source required, and a severity/noise hint.

### 7.3 UI (single window)

```
┌ TTP Hunter ─────────────────────────────────────────────┐
│ Version [ KATA 7.1 ▾ ] (docs-only)   Search [ T1053  ] │
│ ├ Persistence                                           │
│ │  T1053.005 Scheduled Task      ← selected             │
│ └ ...                                                   │
│ ─────────────────────────────────────────────────────── │
│ Query 1 · schtasks.exe creating a task   [curated] [⧉] │
│   <query text>                                          │
│   FP: SCCM, admin scripts                               │
│ Query 2 · ...                     [auto-converted] [⧉] │
│ ⚠ Query 3 not available on KATA 5.0: field not collected │
└─────────────────────────────────────────────────────────┘
```

- Dark blue/black blue-team theme, matching Argus.
- Export: copy one, copy all, or export a technique's queries as a text/markdown
  hunt sheet.

### 7.4 Tech stack (builder's call, stated)

- Name: **Artemis – Threat Hunter** (chosen by the user; mirrors "Argus – Threat Investigator").
- Python 3 backend + **pywebview** front end: the UI is HTML/CSS/JS rendered in a
  native window (Edge WebView2, built into Windows 10/11). Chosen over tkinter
  because the user wants a polished, interactive GUI (live search, instant
  version switching, query cards, copy feedback, dark blue/black theme).
  PyYAML for content, PyInstaller `--onefile` for the .exe.
- Content (techniques, field maps) bundled inside the .exe, with an optional
  external `content/` folder next to the .exe that overrides it, so analysts
  can add or fix detections without rebuilding.

### 7.5 Testing

- Golden tests per version: each curated detection → expected query string.
- Converter tests on a sample of SigmaHQ rules (convertible / correctly rejected).
- When real sample events are available: replay test that each query's
  conditions match the expected events (offline matcher over JSON exports,
  the same format Argus reads).

## 8. Decided by the user

- Target: Kaspersky EDR hunting queries from ATT&CK TTPs.
- Version dropdown, all on-prem deployments.
- Hybrid approach (C).
- Delivered as an executable.
- Output is hunting queries only. TAA (IOA) rules and KUMA correlation rules
  were discussed and explicitly left out of this build.

## 9. Calls made by Claude (open to correction)

- Primary use = ad-hoc analyst hunting → multiple targeted queries + FP notes.
- Windows techniques only in Phase 1; ~30 curated techniques.
- Python + pywebview (HTML UI in a native window) + PyInstaller; source + build
  script delivered, .exe built on Windows.
- In-house Sigma converter rather than pySigma (keeps the .exe small and
  dependency-free; pySigma has no Kaspersky backend anyway).
- Per-version `verified` / `docs-only` status shown in the UI.
- No query execution / API integration.

## 10. Risks and open items for the builder

- **Biggest risk: syntax and field accuracy per version.** Step 1 of the plan is
  researching each version's threat-hunting docs (field list + grammar) and
  recording them as field maps with sources. Without sample events, all versions
  ship as `docs-only`.
- KATA 5.0–6.1 docs may be thinner than 7.x; some fields may be unknowable
  from public docs.
- Sigma → Kaspersky mapping quality will vary; the trust label is the mitigation.
