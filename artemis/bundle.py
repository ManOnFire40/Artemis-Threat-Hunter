"""Assemble the single JSON payload the UI renders."""
import copy
import dataclasses
import json
import re
import sys
from pathlib import Path

import yaml

from artemis import __version__
from artemis.catalog import load_catalog
from artemis.library import Detection, Technique, load_techniques
from artemis.myhunts import load_my_hunts, load_my_yara
from artemis.mysigma import load_my_sigma
from artemis.sigma import ImportReport, convert_text
from artemis.sigma_bundle import load_bundle, load_bundle_rules
from artemis.sigma_rules import generated_rules, resolve_techniques, sigma_empty_reason
from artemis.sigma_rules import load_not_applicable as load_sigma_not_applicable
from artemis.siem import PROFILE_DIR
from artemis.store import CardStore, rule_sources, sigma_summary
from artemis.versions import load_versions, load_vocabulary
from artemis.yara import (compile_check, load_keyword_map, load_not_applicable, load_yara_bundle, map_rule,
                          parse_yara)

APP_NAME = "Artemis Threat Hunter"


def resource_path(rel: str) -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / rel
    return Path(__file__).resolve().parent.parent / rel


def override_dir() -> Path | None:
    if getattr(sys, "frozen", False):
        p = Path(sys.executable).resolve().parent / "content"
        if p.is_dir():
            return p
    return None


def _merge(techniques: list[Technique], extra: list[Technique]) -> list[Technique]:
    by_id = {t.id: copy.copy(t) for t in techniques}
    for t in by_id.values():
        t.detections = list(t.detections)
    for imp in extra:
        if imp.id in by_id:
            by_id[imp.id].detections.extend(imp.detections)
        else:
            by_id[imp.id] = Technique(imp.id, imp.name, imp.tactic, list(imp.detections))
    return list(by_id.values())


def _bundle_info(path: Path) -> dict | None:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return {"rule_count": int(data["rule_count"]), "generated": str(data["generated"])}
    except Exception:
        return None


def _yara_bundle_info(path: Path) -> dict | None:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return {"rule_count": int(data["rule_count"]), "mapped_count": int(data["mapped_count"]),
                "generated": str(data["generated"])}
    except Exception:
        return None


def _curated_yara(content_dir: Path, catalog_ids: set | None) -> tuple[list, list[str]]:
    """Curated rules from content/yara/curated/*.yar; their ATT&CK ids come from each rule's meta."""
    rules, errors = [], []
    kmap_path = content_dir / "yara_attack_map.yaml"
    kmap = load_keyword_map(kmap_path) if kmap_path.is_file() else {}
    for f in sorted((content_dir / "yara" / "curated").glob("*.yar")):
        try:
            got, errs = parse_yara(f.read_text(encoding="utf-8"), "curated", "DRL 1.1")
        except OSError as e:
            errors.append(f"{f.name}: {e.strerror or type(e).__name__}")
            continue
        errors += [f"{f.name}: {e.removeprefix('curated: ')}" for e in errs]
        for r in got:
            map_rule(r, kmap, catalog_ids)
            if r.techniques:
                r.mapping = "curated"
            rules.append(r)
    return rules, errors


def load_taxonomy(content_dir: Path) -> dict:
    """content/sigma_taxonomy.yaml; {} when missing or unreadable (Sigma conversion then reports why)."""
    try:
        data = yaml.safe_load((Path(content_dir) / "sigma_taxonomy.yaml").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


_LICENSE = re.compile(r"^license:[ \t]*(.+?)[ \t]*$", re.M)


def _own_license(text: str) -> str | None:
    """A rule's own top-level `license:` value (the analyst's rules carry no other licence)."""
    m = _LICENSE.search(text or "")
    if not m:
        return None
    v = m.group(1)
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v.strip() or None


def resolve_mine_techniques(ids: list[str], catalog_ids: set | None) -> tuple[list[str], list[str]]:
    """The analyst's technique ids resolved against the ATT&CK catalog, as SigmaHQ tags are: a sub-technique
    the catalog lacks files under its parent, unknown ids are dropped. When none resolves, the ids are kept
    as given so the rule stays reachable. Returns (ids to file under, warnings naming ids not in the
    catalog). Without a real catalog (fallback) ids are kept and there is no warning."""
    ids = list(dict.fromkeys(ids))
    if catalog_ids is None:
        return ids, []
    resolved = resolve_techniques(ids, catalog_ids)
    warnings = []
    for tid in ids:
        if tid in catalog_ids:
            continue
        one = resolve_techniques([tid], catalog_ids)
        if one:
            warnings.append(f"{tid} is not in the ATT&CK catalog; filed under {one[0]}")
        elif resolved:
            warnings.append(f"{tid} is not in the ATT&CK catalog; not filed there")
        else:
            warnings.append(f"{tid} is not in the ATT&CK catalog; filed as given")
    return (resolved or ids), warnings


def _mine_sigma(rules, tax, vocabulary) -> list[Technique]:
    """The analyst's own Sigma rules as hunting-query detections (source mine), filed under each rule's
    technique list. A rule that does not convert keeps its reason in convert_error and makes no card."""
    by_tid: dict[str, list[Detection]] = {}
    for r in rules:
        if r.license is None:
            r.license = _own_license(r.text)
        try:
            _ids, det = convert_text(r.text, r.rule_id, tax, vocabulary, None, (), require_tags=False)
        except Exception as e:  # _Skip carries the reason; anything else is reported the same way
            r.convert_error = str(e) or type(e).__name__
            continue
        det.source, det.rule_id, det.title = "mine", r.rule_id, r.title
        det.author, det.created, det.modified = r.author, r.created, r.modified
        for tid in r.resolved_techniques or []:
            by_tid.setdefault(tid, []).append(det)
    return [Technique(id=t, name=t, tactic="", detections=d) for t, d in sorted(by_tid.items())]


_GEN_CACHE: dict = {}  # generation is pure: (taxonomy, technique, detection) -> (rules, reasons)


def _generate_one(t: Technique, det: Detection, tax, tax_key: str):
    key = (tax_key, t.id, t.name, t.tactic, det.title, det.description, det.false_positives, det.event,
           det.ast, det.source, det.author, det.level, det.hunt_id, det.service, det.created, det.modified)
    hit = _GEN_CACHE.get(key)
    if hit is None:
        hit = generated_rules([dataclasses.replace(t, detections=[det])], tax)
        if len(_GEN_CACHE) > 20_000:
            _GEN_CACHE.clear()
        _GEN_CACHE[key] = hit
    return [copy.deepcopy(r) for r in hit[0]], {k: list(v) for k, v in hit[1].items()}


def _generated(techniques: list[Technique], tax) -> tuple[list, dict[str, list[str]]]:
    """Generated Sigma for curated and built-once mine detections. Each detection that yields a rule is
    linked to it (detection.rule_id), so its cards and the rule's conversion status are one compile."""
    rules, reasons = [], {}
    tax_key = json.dumps(tax, sort_keys=True, default=str)
    for t in techniques:
        for det in t.detections:
            if det.source not in ("curated", "mine") or det.raw_queries is not None or det.ast is None:
                continue  # pasted hunts have no structure to write as Sigma
            got, why = _generate_one(t, det, tax, tax_key)
            for tid, lines in why.items():
                reasons.setdefault(tid, []).extend(lines)
            for r in got:
                origin = "your hunt" if det.source == "mine" else "curated detection"
                r.from_hunt = det.source == "mine"
                r.mapping = {tid: f'generated from {origin} "{det.title}"' for tid in r.techniques}
                if det.rule_id is None:
                    det.rule_id = r.rule_id
                rules.append(r)
    return rules, reasons


def build_payload(content_dir: Path, override: Path | None = None, sigma: ImportReport | None = None,
                  bundle_path: Path | None = None, my_dir: Path | None = None,
                  yara_bundle_path: Path | None = None) -> tuple[dict, CardStore]:
    content_dir = Path(content_dir)
    version_errors: list[str] = []
    versions = load_versions(content_dir, override, errors=version_errors,
                             profiles=None if my_dir is None else Path(my_dir) / PROFILE_DIR)
    fields, event_kinds = load_vocabulary(content_dir)
    dirs = [content_dir / "techniques"]
    if override is not None and (Path(override) / "techniques").is_dir():
        dirs.append(Path(override) / "techniques")
    curated, errors = load_techniques(dirs, fields, event_kinds)
    if bundle_path is None and my_dir is not None:  # SigmaHQ synced into the data folder wins over the built-in one
        from artemis.sigma_sync import sigmahq_bundle_path
        bundle_path = sigmahq_bundle_path(Path(my_dir))
    bundle_path = Path(bundle_path) if bundle_path is not None else content_dir / "sigma_bundle.json"
    auto = load_bundle(bundle_path)
    if sigma is not None:
        auto = auto + list(sigma.techniques)
    tax = load_taxonomy(content_dir)
    mine: list[Technique] = []
    my_sigma: list = []
    if my_dir is not None:
        mine, mine_errors = load_my_hunts(Path(my_dir) / "my-hunts", fields, event_kinds)
        my_sigma, sigma_errors = load_my_sigma(Path(my_dir) / "my-sigma")
        errors = errors + mine_errors + sigma_errors
    catalog, source = load_catalog(content_dir, curated, auto + mine)
    real_ids = {c["id"] for c in catalog} if source != "fallback" else None
    for r in my_sigma:
        r.resolved_techniques = resolve_mine_techniques(r.resolved_techniques or [], real_ids)[0]
    mine_sigma = _mine_sigma(my_sigma, tax, fields)
    if source == "fallback":  # the fallback catalog lists the techniques that have content
        catalog, source = load_catalog(content_dir, curated, auto + mine + mine_sigma)
    by_cat = {c["id"]: c for c in catalog}
    for t in mine + mine_sigma:  # my-hunts loads with name = id and no tactic: use the catalog's
        c = by_cat.get(t.id)
        if c:
            t.name = c["name"]
            t.tactic = (c.get("tactics") or [""])[0]
    gen_rules, sigma_reasons = _generated(curated + mine, tax)
    for r in gen_rules:
        r.resolved_techniques = resolve_mine_techniques(r.resolved_techniques or [], real_ids)[0]
    merged = _merge(_merge(_merge(_merge(curated, []), auto), mine), mine_sigma)
    known = {c["id"] for c in catalog}
    catalog = list(catalog)
    unfiled = [Technique(tid, tid, "", []) for r in my_sigma for tid in r.resolved_techniques or []]
    for t in sorted(merged + unfiled, key=lambda t: t.id):
        if t.id not in known:  # ids outside the catalog still appear
            catalog.append({"id": t.id, "name": t.name, "tactics": [t.tactic], "platforms": [],
                            "is_subtechnique": "." in t.id,
                            "parent_id": t.id.split(".")[0] if "." in t.id else None})
            known.add(t.id)
    catalog_ids = {c["id"] for c in catalog} if source != "fallback" else None
    yara_rules, yara_errors = _curated_yara(content_dir, catalog_ids)
    compile_check(yara_rules)  # my rules are checked as they load; forge rules at build time
    if yara_bundle_path is None and my_dir is not None:  # YARA Forge synced into the data folder wins too
        from artemis.yara_sync import bundle_path as synced_yara_bundle
        yara_bundle_path = synced_yara_bundle(Path(my_dir))
    yara_bundle_path = Path(yara_bundle_path) if yara_bundle_path is not None else content_dir / "yara_bundle.json"
    yara_rules += load_yara_bundle(yara_bundle_path)
    if my_dir is not None:
        mine_yara, my_yara_errors = load_my_yara(Path(my_dir) / "my-yara")
        yara_rules += mine_yara
        yara_errors += my_yara_errors
    sigma_rules = my_sigma + load_bundle_rules(bundle_path) + gen_rules
    store = CardStore(merged, versions, yara_rules, sigma_rules=sigma_rules, catalog=catalog)
    store.catalog_ids = real_ids  # the ATT&CK catalog's own ids (None for the fallback), for save warnings
    sigma_na_file = load_sigma_not_applicable(content_dir)
    sigma_na = {t["id"]: r for t in catalog if (r := sigma_empty_reason(t, sigma_na_file))}
    sigma_cov, sigma_empty = sigma_summary(store.library("sigma"), catalog, sigma_na_file)
    payload = {
        "app": {"name": APP_NAME, "version": __version__},
        "versions": [{"id": v.id, "label": v.label, "status": v.status, "supported": v.supported,
                      "unsupported_message": v.unsupported_message, "group": v.group,
                      "caveats": list(v.caveats)} for v in versions],
        "catalog_source": source,
        "techniques": catalog,
        "coverage": {v.id: store.coverage(v.id) for v in versions},
        "errors": version_errors + errors + yara_errors,
        "sigma": None if sigma is None else {
            "converted": sigma.converted, "skipped": [[f, r] for f, r in sigma.skipped]},
        "bundle": _bundle_info(bundle_path),
        "yara_coverage": store.yara_coverage(),
        "yara_not_applicable": load_not_applicable(content_dir / "yara_not_applicable.yaml"),
        "yara_bundle": _yara_bundle_info(yara_bundle_path),
        "sigma_coverage": sigma_cov,
        "sigma_sources": rule_sources(store.library("sigma")),
        "yara_sources": store.yara_sources(),
        "sigma_not_applicable": sigma_na,
        "sigma_empty": sigma_empty,
        "sigma_reasons": sigma_reasons,
        "rules_counts": store.rules_counts(),
        "vocabulary": {"fields": sorted(fields), "event_kinds": sorted(event_kinds)},
    }
    if my_dir is not None:
        payload["app"]["data_dir"] = str(my_dir)
    return payload, store
