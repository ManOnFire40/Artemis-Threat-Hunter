"""Entry point: `python -m artemis` opens the desktop window;
`python -m artemis --export-html PATH [--with-sigma] [--with-sigmahq-text] [--with-yara-forge]` writes the
standalone HTML file;
`--docs-pdf PATH [--docs-author NAME]` prints the documentation (the Docs tab) as a dark PDF (needs Playwright);
`--build-catalog`, `--build-sigma-bundle` and `--build-yara-bundle` build the bundled content at build time."""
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
    parser.add_argument("--check-yara-curated", action="store_true",
                        help="compile every curated YARA rule with yara-python (warns only) and exit")
    args = parser.parse_args(argv)
    if args.with_sigmahq_text:
        args.with_sigma = True
    if args.check_yara_curated:
        return _check_yara_curated()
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
