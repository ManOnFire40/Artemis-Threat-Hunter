"""Build and load the AST-serialized Sigma bundle (content/sigma_bundle.json)."""
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis.detection_ast import ast_from_json, ast_to_json
from artemis.library import Detection, Technique
from artemis.sigma import _Skip, convert_text
from artemis.sigma_rules import SigmaRule, parse_sigma, rule_from_text, techniques_from_tags


def build_bundle(rule_dirs: list[Path], taxonomy_path: Path, vocabulary: set[str],
                 catalog_ids: set[str] | None) -> dict:
    tax = yaml.safe_load(Path(taxonomy_path).read_text(encoding="utf-8"))
    detections, skipped, rules = [], [], []
    drop = ("deprecated", "unsupported")
    for folder in rule_dirs:
        for path in sorted(Path(folder).rglob("*.yml")):
            ids, det, error, text = None, None, None, None
            try:
                text = path.read_bytes().decode("utf-8")  # byte-exact: no newline translation
                ids, det = convert_text(text, path.stem, tax, vocabulary, catalog_ids, drop)
            except _Skip as e:
                error = str(e)
            except Exception as e:  # the builder never raises on a file
                error = str(e) or type(e).__name__
            if error is not None:
                skipped.append([str(path), error])
            rule = None
            try:
                parsed = parse_sigma(text, path.stem)[0] if text is not None else None
                if parsed is not None and techniques_from_tags(parsed):
                    rule = rule_from_text(text, "sigmahq", license="DRL 1.1", default_title=path.stem,
                                          catalog_ids=catalog_ids)
                    rules.append({
                        "rule_id": rule.rule_id, "title": rule.title, "text": text, "author": rule.author,
                        "license": "DRL 1.1", "reference": rule.reference, "level": rule.level,
                        "status": rule.status, "tags": rule.tags, "techniques": rule.techniques,
                        "resolved_techniques": rule.resolved_techniques,
                        "logsource": rule.logsource, "convert_error": error})
            except Exception:  # one odd file must not stop the build
                rule = None
            if det is not None:
                detections.append({
                    "techniques": ids, "title": det.title, "description": det.description,
                    "false_positives": det.false_positives, "event": det.event, "ast": ast_to_json(det.ast),
                    "sigma_id": det.sigma_id, "author": det.author, "level": det.level, "status": det.status,
                    "rule_id": rule.rule_id if rule else None})
    detections.sort(key=lambda d: (d["techniques"][0], d["sigma_id"] or "", d["title"]))
    skipped.sort()
    return {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rule_count": len(detections), "detections": detections, "skipped": skipped,
            "rules": sorted(rules, key=lambda r: (r["techniques"][0], r["rule_id"], r["title"]))}


def load_bundle(path: Path) -> list[Technique]:
    """One Technique per id; [] when the file is missing or invalid."""
    path = Path(path)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        by_id: dict[str, Technique] = {}
        for d in data["detections"]:
            det = Detection(
                title=d["title"], description=d.get("description") or "",
                false_positives=d.get("false_positives") or "Not documented", event=d["event"],
                ast=ast_from_json(d["ast"]), source="auto", sigma_id=d.get("sigma_id"),
                author=d.get("author"), level=d.get("level"), status=d.get("status"),
                rule_id=d.get("rule_id"))
            for tid in d["techniques"]:
                tech = by_id.setdefault(tid, Technique(id=tid, name=tid, tactic="Imported", detections=[]))
                tech.detections.append(det)
        return sorted(by_id.values(), key=lambda t: t.id)
    except Exception:  # a corrupt bundle must not crash the app
        return []


def load_bundle_rules(path: Path) -> list[SigmaRule]:
    """SigmaHQ rule records from the bundle; [] when the file is missing, corrupt or has no `rules` key."""
    path = Path(path)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        out = []
        for r in data.get("rules") or []:
            try:
                techs = list(r["techniques"])
                out.append(SigmaRule(
                    rule_id=r["rule_id"], title=r["title"], text=r["text"], source="sigmahq",
                    author=r.get("author"), license=r.get("license"), reference=r.get("reference"),
                    level=r.get("level"), status=r.get("status"), tags=list(r.get("tags") or []),
                    techniques=techs, mapping={t: f"tag attack.{t.lower()}" for t in techs},
                    logsource=dict(r.get("logsource") or {}), convert_error=r.get("convert_error"),
                    resolved_techniques=(list(r["resolved_techniques"])
                                         if r.get("resolved_techniques") is not None else None)))
            except Exception:  # skip one malformed record, keep the rest
                continue
        return out
    except Exception:
        return []
