"""Detection-as-code: export rules into a Git repository layout, with checks ready for CI/CD.

Layout written into the chosen folder (a Git working copy, or a plain folder to commit yourself):
  detections/<platform id>/<slug>.yml   one file per hunt query / saved rule (artemis-detection/1)
  sigma/<slug>.yml                      your own Sigma rules, text unchanged
  tests/check_detections.py             a standalone checker (Python 3 + PyYAML, no Artemis needed)
  .github/workflows/artemis-detections.yml and .gitlab-ci.yml   run the checker on every push and pull request
  README.md                             what the layout is and how to run the checks

A detection file carries the query and its metadata (ATT&CK techniques, description, false positives, level,
author) and, when an attack simulation check proved it, the Atomic Red Team tests it caught. The checker
validates the schema, unique ids, technique ids and simple query sanity per language (no Splunk commands that
write, AQL starts with SELECT, balanced quotes and brackets), and the Sigma rules' required keys.

Export never deletes: files Artemis wrote before and no longer has are listed as stale, for the analyst to remove.
Git: commit is a separate step the analyst takes (git add + commit in that folder); push only when asked.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis import team

SCHEMA = "artemis-detection/1"
MANIFEST = ".artemis-dac.json"
_SLUG = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    return _SLUG.sub("-", str(text).lower()).strip("-")[:80] or "detection"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Literal(str):
    pass


def _lit(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|" if "\n" in data else None)


yaml.add_representer(_Literal, _lit, Dumper=yaml.SafeDumper)


def detection_doc(item: dict) -> str:
    doc = {"schema": SCHEMA, "id": item["id"], "title": item["title"], "platform": item["platform"],
           "platform_label": item.get("platform_label") or item["platform"], "language": item.get("dialect") or "",
           "techniques": item.get("techniques") or [], "level": item.get("level") or "medium",
           "status": item.get("status") or "experimental", "author": item.get("author") or "",
           "description": item.get("description") or "", "false_positives": item.get("false_positives") or "",
           "event": item.get("event") or "", "source": item.get("source") or "", "query": _Literal(item["query"])}
    if item.get("validation"):
        doc["validation"] = item["validation"]
    doc["exported"] = _now()
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=10000)


def export(folder, items: list, sigma: list, overwrite: bool = True) -> dict:
    """Write the layout. items: detections (see detection_doc); sigma: [{"id", "title", "text"}].
    Returns {"written": [...relative paths], "unchanged": n, "stale": [...], "folder"}."""
    root = Path(folder)
    if not root.is_dir():
        raise ValueError("the folder does not exist")
    if not items and not sigma:
        raise ValueError("pick at least one rule to export")
    written, unchanged, now_files, used = [], 0, set(), set()

    def put(rel: str, text: str):
        nonlocal unchanged
        p = root / rel
        now_files.add(rel)
        if p.exists():
            if p.read_text(encoding="utf-8") == text:
                unchanged += 1
                return
            if not overwrite:
                return
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
        written.append(rel)

    def unique(rel: str) -> str:
        base, n = rel, 2
        while rel.lower() in used:
            rel = base.replace(".yml", f"-{n}.yml")
            n += 1
        used.add(rel.lower())
        return rel

    for it in items:
        text = detection_doc(it)
        # The exported stamp changes every time: compare without it so unchanged rules stay unchanged.
        rel = unique(f"detections/{_slug(it['platform'])}/{_slug(it['title'])}.yml")
        old = root / rel
        if old.exists() and _strip_stamp(old.read_text(encoding="utf-8")) == _strip_stamp(text):
            now_files.add(rel)
            unchanged += 1
            continue
        put(rel, text)
    for r in sigma:
        put(unique(f"sigma/{_slug(r.get('title') or r.get('id'))}.yml"), r["text"] if r["text"].endswith("\n") else r["text"] + "\n")
    put("tests/check_detections.py", CHECKER)
    put(".github/workflows/artemis-detections.yml", GITHUB_WORKFLOW)
    put(".gitlab-ci.yml", GITLAB_CI)
    put("README.md", README.format(count=len(items), sigma=len(sigma)))
    try:
        old_files = set(json.loads((root / MANIFEST).read_text(encoding="utf-8")).get("files") or [])
    except (OSError, ValueError):
        old_files = set()
    stale = sorted(f for f in old_files - now_files if (root / f).exists())
    (root / MANIFEST).write_text(json.dumps({"files": sorted(now_files), "exported": _now()}, indent=1) + "\n",
                                 encoding="utf-8", newline="\n")
    return {"written": written, "unchanged": unchanged, "stale": stale, "folder": str(root),
            "git": (root / ".git").exists()}


def _strip_stamp(text: str) -> str:
    return re.sub(r"(?m)^exported: .*$", "", text)


def commit(folder, message: str, author: str, git_runner=None) -> dict:
    root = Path(folder)
    if not (root / ".git").exists():
        raise ValueError("this folder is not a Git working copy")
    steps = [team._git(root, ["add", "-A"], git_runner)]
    steps.append(team._git(root, ["-c", f"user.name={author or 'Artemis'}", "-c", "user.email=artemis@localhost",
                                  "commit", "-m", message or "Artemis: update detections"], git_runner, allow_fail=True))
    return {"steps": steps, "committed": steps[-1]["ok"],
            "nothing": not steps[-1]["ok"] and "nothing to commit" in steps[-1]["output"]}


def push(folder, git_runner=None) -> dict:
    return team._git(Path(folder), ["push"], git_runner)


def check(folder) -> list[str]:
    """Run the bundled checker's logic in-process; [] when everything passes."""
    ns: dict = {"__name__": "artemis_dac_check"}
    exec(compile(CHECKER, "check_detections.py", "exec"), ns)  # noqa: S102 (our own constant)
    return ns["check"](Path(folder))


README = """# Detections as code

Exported from Artemis Threat Hunter: {count} detection(s) and {sigma} Sigma rule(s).

- `detections/<platform>/*.yml`: one query per file (schema `artemis-detection/1`): the query, the ATT&CK
  techniques, description, false positives, level and author. `validation` lists the Atomic Red Team tests an
  attack simulation check proved the query catches.
- `sigma/*.yml`: Sigma rules, text unchanged.
- `tests/check_detections.py`: checks every file (schema, unique ids, technique ids, query sanity). Run it with
  `python tests/check_detections.py` (needs PyYAML). CI runs it on every push and pull request:
  `.github/workflows/artemis-detections.yml` (GitHub Actions) and `.gitlab-ci.yml` (GitLab CI).

Deploying the queries to your SIEM or EDR is a separate step for your pipeline; Artemis can also export a single
hunt as a saved search or detection rule from its Run window.
"""

GITHUB_WORKFLOW = """name: Artemis detections
on:
  push:
  pull_request:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install pyyaml
      - run: python tests/check_detections.py
"""

GITLAB_CI = """artemis-detections:
  image: python:3.12-slim
  script:
    - pip install pyyaml
    - python tests/check_detections.py
"""

CHECKER = r'''"""Checks the detections exported by Artemis Threat Hunter. Exit code 0 when every file passes.
Usage: python tests/check_detections.py [repository folder]"""
import re
import sys
from pathlib import Path

import yaml

TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
LEVELS = {"informational", "low", "medium", "high", "critical"}
REQUIRED = ("schema", "id", "title", "platform", "query", "techniques")
SPL_WRITES = re.compile(r"\|\s*(delete|outputlookup|outputcsv|collect|sendemail|sendalert|script|run)\b", re.I)


def _balanced(q):
    """Brackets balance outside quoted strings."""
    depth, quote, esc = [], None, False
    pairs = {")": "(", "]": "[", "}": "{"}
    for ch in q:
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth.append(ch)
        elif ch in pairs:
            if not depth or depth.pop() != pairs[ch]:
                return False
    return not depth and quote is None


def _query_problems(doc):
    q, lang = str(doc.get("query") or ""), str(doc.get("language") or "")
    out = []
    if not q.strip():
        out.append("empty query")
    if lang == "spl" and SPL_WRITES.search(q):
        out.append("SPL query writes data (delete, outputlookup, collect, sendalert ...)")
    if lang == "aql" and not q.lstrip().upper().startswith("SELECT"):
        out.append("AQL query must start with SELECT")
    if lang == "kusto" and re.match(r"\s*\.", q):
        out.append("Kusto control commands (.set, .drop ...) are not hunts")
    if lang in ("spl", "aql", "kusto", "eql", "esql", "elastic_kql", "cql", "xql", "s1ql") and not _balanced(q):
        out.append("unbalanced quotes or brackets")
    return out


def check(root):
    root = Path(root)
    problems, ids = [], {}
    for p in sorted((root / "detections").rglob("*.yml")):
        rel = p.relative_to(root).as_posix()
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            problems.append(f"{rel}: not valid YAML ({str(e).splitlines()[0]})")
            continue
        if not isinstance(doc, dict):
            problems.append(f"{rel}: not a mapping")
            continue
        missing = [k for k in REQUIRED if not doc.get(k)]
        if missing:
            problems.append(f"{rel}: missing {', '.join(missing)}")
        if doc.get("schema") and doc["schema"] != "artemis-detection/1":
            problems.append(f"{rel}: unknown schema {doc['schema']}")
        if doc.get("id") in ids:
            problems.append(f"{rel}: id {doc['id']} is also used by {ids[doc['id']]}")
        ids.setdefault(doc.get("id"), rel)
        bad = [t for t in doc.get("techniques") or [] if not TECH.match(str(t))]
        if bad:
            problems.append(f"{rel}: not ATT&CK technique ids: {', '.join(map(str, bad))}")
        if doc.get("level") and doc["level"] not in LEVELS:
            problems.append(f"{rel}: level must be one of {', '.join(sorted(LEVELS))}")
        problems += [f"{rel}: {m}" for m in _query_problems(doc)]
    sigma_ids = {}
    for p in sorted((root / "sigma").glob("*.yml")):
        rel = p.relative_to(root).as_posix()
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            problems.append(f"{rel}: not valid YAML ({str(e).splitlines()[0]})")
            continue
        if not isinstance(doc, dict):
            problems.append(f"{rel}: not a mapping")
            continue
        for k in ("title", "logsource", "detection"):
            if not doc.get(k):
                problems.append(f"{rel}: missing {k}")
        if isinstance(doc.get("detection"), dict) and "condition" not in doc["detection"]:
            problems.append(f"{rel}: detection has no condition")
        if doc.get("level") and doc["level"] not in LEVELS:
            problems.append(f"{rel}: level must be one of {', '.join(sorted(LEVELS))}")
        if doc.get("id"):
            if doc["id"] in sigma_ids:
                problems.append(f"{rel}: id {doc['id']} is also used by {sigma_ids[doc['id']]}")
            sigma_ids.setdefault(doc["id"], rel)
    return problems


if __name__ == "__main__":
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    found = check(folder)
    for line in found:
        print("FAIL", line)
    count = len(list((folder / "detections").rglob("*.yml"))) + len(list((folder / "sigma").glob("*.yml")))
    print(f"{count} file(s) checked, {len(found)} problem(s)")
    sys.exit(1 if found else 0)
'''
