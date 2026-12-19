"""Entry point: `python -m artemis` opens the desktop window;
`python -m artemis --export-html PATH [--with-sigma] [--with-sigmahq-text] [--with-yara-forge]` writes the
standalone HTML file;
`--docs-pdf PATH [--docs-author NAME]` prints the documentation (the Docs tab) as a dark PDF (needs Playwright);
`--intel-refresh [--intel-only SOURCES]` pulls the Intel feed (for a daily cron job or scheduled task; API keys
from ARTEMIS_NVD_API_KEY, ARTEMIS_OTX_API_KEY, ARTEMIS_MISP_URL / ARTEMIS_MISP_KEY, ARTEMIS_GIB_USER /
ARTEMIS_GIB_API_KEY); `--intel-digest PATH [--intel-platform ID]` writes the top of the feed as .md or .pdf;
`--run-scheduled [--all]` runs the scheduled hunts that are due (connections from ARTEMIS_<PLATFORM>_URL /
ARTEMIS_<PLATFORM>_TOKEN); `--build-atomic-index`, `--build-d3fend-index`, `--build-catalog`, `--build-sigma-bundle` and `--build-yara-bundle` build the bundled content at build time."""
import argparse
import json
import sys
from pathlib import Path


def _build_catalog(stix: Path, out: Path) -> int:
    from artemis.catalog import build_catalog
    catalog = build_catalog(stix)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(catalog, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {out} ({len(catalog['techniques'])} techniques)")
    return 0


def _build_sigma_bundle(out: Path, rule_dirs: list[Path]) -> int:
    from artemis.bundle import resource_path
    from artemis.catalog import load_catalog
    from artemis.sigma_bundle import build_bundle
    from artemis.versions import load_vocabulary
    content = resource_path("content")
    techniques, source = load_catalog(content, [], [])
    catalog_ids = {t["id"] for t in techniques} if source != "fallback" else None
    vocab = load_vocabulary(content)[0]
    bundle = build_bundle(rule_dirs, content / "sigma_taxonomy.yaml", vocab, catalog_ids)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
    (out.parent / "sigma_bundle_skipped.json").write_text(
        json.dumps(bundle["skipped"], ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"converted {bundle['rule_count']}, skipped {len(bundle['skipped'])}")
    return 0


def _expand_yar(paths: list[Path]) -> list[Path]:
    """Directories expand to every .yar/.yara file below them (keeps the build's command line short)."""
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in (".yar", ".yara"))
        else:
            files.append(p)
    return files


def _check_yara_curated() -> int:
    """Compile every curated rule with yara-python. Warns, never fails (the build continues)."""
    from artemis.bundle import resource_path
    from artemis.yara import parse_yara
    try:
        import yara
    except Exception:
        print("  WARNING: yara-python is not available; the curated YARA rules were not compile-checked.")
        return 0
    ok = total = 0
    for f in sorted((resource_path("content") / "yara" / "curated").glob("*.yar")):
        rules, errors = parse_yara(f.read_text(encoding="utf-8"), "curated")
        for e in errors:
            print(f"  WARNING: {f.name}: {e}")
        for r in rules:
            total += 1
            try:
                yara.compile(source=r.text)
                ok += 1
            except Exception as e:
                print(f"  WARNING: curated rule {r.name} ({f.name}) does not compile: {e}")
    print(f"  curated YARA rules compiled: {ok}/{total}")
    return 0


def _build_yara_bundle(out: Path, yar_files: list[Path]) -> int:
    missing = [p for p in yar_files if not p.exists()]
    if missing:
        print("not found: " + ", ".join(str(p) for p in missing))
        return 1
    yar_files = _expand_yar(yar_files)
    if not yar_files:
        print("no .yar files found")
        return 1
    from artemis.bundle import resource_path
    from artemis.catalog import load_catalog
    from artemis.yara import build_yara_bundle
    content = resource_path("content")
    techniques, source = load_catalog(content, [], [])
    catalog_ids = {t["id"] for t in techniques} if source != "fallback" else None
    bundle = build_yara_bundle(yar_files, content / "yara_attack_map.yaml", catalog_ids, None)
    if not bundle["rule_count"]:
        print(f"no YARA rule parsed (dropped {len(bundle['dropped'])}); {out} not written")
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
    (out.parent / "yara_bundle_dropped.json").write_text(
        json.dumps(bundle["dropped"], ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"rules {bundle['rule_count']}, mapped {bundle['mapped_count']}, dropped {len(bundle['dropped'])}")
    return 0


def _intel_api():
    from artemis.app import Api
    from artemis.myhunts import data_dir
    return Api(data_dir=data_dir(), dialog=lambda kind, name="": None)


def _intel_refresh(only: str) -> int:
    import time
    from artemis import intel_store
    api = _intel_api()
    wanted = [s.strip() for s in only.split(",") if s.strip()]
    bad = [s for s in wanted if s not in intel_store.SOURCES]
    if bad:
        print(f"unknown source(s): {', '.join(bad)}", file=sys.stderr)
        return 2
    res = api.intel_refresh(wanted or None)
    if "error" in res:
        print(f"error: {res['error']}", file=sys.stderr)
        return 2
    job = api._intel_job
    job["thread"].join()
    failed = 0
    for sid, r in (job.get("results") or {}).items():
        if r.get("ok"):
            print(f"  {r['label']}: {r.get('added', 0)} new ({r['seconds']} s)")
        else:
            failed += 1
            print(f"  {r['label']}: FAILED - {r.get('error')}")
    print(f"Intel feed refreshed at {job.get('finished')}" + (f"; {failed} source(s) failed" if failed else ""))
    return 1 if failed and failed == len(job.get("results") or {}) else 0


def _intel_digest(path: Path, platform: str) -> int:
    from artemis.app import Api
    from artemis.myhunts import data_dir
    fmt = "pdf" if path.suffix.lower() == ".pdf" else "md"
    api = Api(data_dir=data_dir(), dialog=lambda kind, name="": str(path))
    res = api.intel_digest(platform, fmt, {}, 40)
    if "error" in res:
        print(f"error: {res['error']}", file=sys.stderr)
        return 2
    print(f"Wrote {res['path']}")
    return 0


def _run_scheduled(run_all: bool) -> int:
    """Run the scheduled hunts that are due (or all with --all), with connections from the environment."""
    from datetime import datetime
    from artemis import schedule
    api = _intel_api()
    base = api._data_dir
    hunts = schedule.load(base)["hunts"]
    todo = [h for h in hunts if h.get("enabled", True)] if run_all else schedule.due(hunts, datetime.now().astimezone())
    if not todo:
        print("No scheduled hunt is due.")
        return 0
    failed = 0
    for h in todo:
        rec = schedule.run_one(base, h["id"], api._run_query)
        if rec["status"] == "ok":
            print(f"  {h['title']}: {rec['count']} row(s), {rec['new']} new")
        else:
            failed += 1
            print(f"  {h['title']}: {rec['status'].upper()} - {rec['error']}")
    s = schedule.summary(base)
    print(f"{len(todo)} scheduled hunt(s) run; {s['new_hits']} new hit(s) since the summary was last read")
    return 1 if failed == len(todo) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="artemis", description="Artemis Threat Hunter")
    parser.add_argument("--export-html", metavar="PATH", type=Path,
                        help="write a standalone offline HTML file and exit")
    parser.add_argument("--with-sigma", action="store_true",
                        help="with --export-html: include the bundled SigmaHQ detections and rule metadata")
    parser.add_argument("--with-sigmahq-text", action="store_true",
                        help="with --export-html: also include SigmaHQ rule text (DRL 1.1; implies --with-sigma)")
    parser.add_argument("--with-yara-forge", action="store_true",
                        help="with --export-html: include YARA Forge rule text (per-rule licences; large)")
    parser.add_argument("--build-catalog", nargs=2, metavar=("STIX_JSON", "OUT_JSON"), type=Path,
                        help="build content/attack_catalog.json from MITRE STIX data and exit")
    parser.add_argument("--build-sigma-bundle", nargs="+", metavar=("OUT_JSON", "RULES_DIR"), type=Path,
                        help="convert Sigma rule folders into a bundle file and exit")
    parser.add_argument("--build-yara-bundle", nargs="+", metavar=("OUT_JSON", "YAR_FILE_OR_DIR"), type=Path,
                        help="parse and ATT&CK-map .yar files (or folders of them) into a bundle file and exit")
    parser.add_argument("--docs-pdf", metavar="PATH", type=Path,
                        help="write the documentation (the Docs tab, with screenshots) as a PDF and exit; needs Playwright")
    parser.add_argument("--docs-author", metavar="NAME", default="",
                        help="with --docs-pdf: the name on the cover and in the footer")
    parser.add_argument("--intel-refresh", action="store_true",
                        help="pull the Intel feed (CVEs, CISA KEV, EPSS, ATT&CK, news, OTX/MISP/Group-IB with keys) and exit")
    parser.add_argument("--intel-only", metavar="SOURCES", default="",
                        help="with --intel-refresh: only these sources, comma separated (kev,epss,cvelist,nvd,attack,rss,otx,misp,gib)")
    parser.add_argument("--intel-digest", metavar="PATH", type=Path,
                        help="write the highest-priority Intel feed items as Markdown (.md) or PDF (.pdf) and exit")
    parser.add_argument("--intel-platform", metavar="ID", default="splunk_spl",
                        help="with --intel-digest: the platform whose query coverage counts (default splunk_spl)")
    parser.add_argument("--run-scheduled", action="store_true",
                        help="run the scheduled hunts that are due (for Windows Task Scheduler or cron); connections "
                             "from ARTEMIS_<PLATFORM>_URL / ARTEMIS_<PLATFORM>_TOKEN")
    parser.add_argument("--all", action="store_true", help="with --run-scheduled: run every enabled schedule now")
    parser.add_argument("--build-atomic-index", nargs=2, metavar=("INDEX_YAML", "OUT_JSON"), type=Path,
                        help="build content/atomic_tests.json from Atomic Red Team's atomics/Indexes/index.yaml")
    parser.add_argument("--build-d3fend-index", nargs=2, metavar=("D3FEND_TTL", "OUT_JSON"), type=Path,
                        help="build content/d3fend_map.json from the D3FEND ontology (d3fend-protege.ttl)")
    parser.add_argument("--check-yara-curated", action="store_true",
                        help="compile every curated YARA rule with yara-python (warns only) and exit")
    args = parser.parse_args(argv)
    if args.with_sigmahq_text:
        args.with_sigma = True
    if args.check_yara_curated:
        return _check_yara_curated()
    if args.run_scheduled:
        return _run_scheduled(args.all)
    if args.build_atomic_index:
        from artemis import atomic
        doc = atomic.build_index(args.build_atomic_index[0].read_text(encoding="utf-8"))
        args.build_atomic_index[1].write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        print(f"Wrote {args.build_atomic_index[1]} ({len(doc['techniques'])} techniques)")
        return 0
    if args.build_d3fend_index:
        from artemis import d3fend
        doc = d3fend.build_index(args.build_d3fend_index[0].read_text(encoding="utf-8"))
        args.build_d3fend_index[1].write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        print(f"Wrote {args.build_d3fend_index[1]} ({len(doc['techniques'])} techniques)")
        return 0
    if args.intel_refresh:
        return _intel_refresh(args.intel_only)
    if args.intel_digest is not None:
        return _intel_digest(args.intel_digest, args.intel_platform)
    if args.docs_pdf is not None:
        from artemis.docs_pdf import render_pdf
        try:
            render_pdf(args.docs_pdf, author=args.docs_author)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Wrote {args.docs_pdf}")
        return 0
    if args.build_catalog:
        return _build_catalog(*args.build_catalog)
    if args.build_sigma_bundle:
        if len(args.build_sigma_bundle) < 2:
            parser.error("--build-sigma-bundle needs OUT_JSON and at least one RULES_DIR")
        return _build_sigma_bundle(args.build_sigma_bundle[0], args.build_sigma_bundle[1:])
    if args.build_yara_bundle:
        if len(args.build_yara_bundle) < 2:
            parser.error("--build-yara-bundle needs OUT_JSON and at least one YAR_FILE")
        return _build_yara_bundle(args.build_yara_bundle[0], args.build_yara_bundle[1:])
    if args.export_html is not None:
        from artemis.bundle import build_payload, override_dir, resource_path
        from artemis.exporter import export_html
        content = resource_path("content")
        # Without --with-sigma, point at a missing bundle so counts match the curated-only cards.
        bundle_path = None if args.with_sigma else content / "__no_bundle__.json"
        from artemis.myhunts import data_dir
        payload, store = build_payload(content, override_dir(), bundle_path=bundle_path, my_dir=data_dir())
        yara = store.export_yara(include_forge=args.with_yara_forge)
        if not args.with_yara_forge:  # chips, header and About must match the rules the page holds
            payload = {**payload, "yara_coverage": {tid: len(rules) for tid, rules in yara.items()},
                       "yara_bundle": None}
        rules = store.export_rules(include_forge=args.with_yara_forge, include_sigmahq=args.with_sigma,
                                   sigmahq_text=args.with_sigmahq_text)
        export_html(payload, args.export_html, cards=store.export_cards(curated_only=not args.with_sigma),
                    yara=yara, rules=rules)
        print(f"Wrote {args.export_html}")
        return 0
    from artemis.app import run_desktop  # lazy: needs pywebview, only for the window
    return run_desktop() or 0


if __name__ == "__main__":
    sys.exit(main())
