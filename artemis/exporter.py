"""Build the single-file HTML UI: inline CSS, JS and the JSON payload."""
import json
import re
from pathlib import Path

UI_DIR = Path(__file__).resolve().parent / "ui"
PAYLOAD_MARK = "/*__ARTEMIS_PAYLOAD__*/null"
STYLE_MARK = "/*__ARTEMIS_STYLE__*/"
SCRIPT_MARK = "/*__ARTEMIS_SCRIPT__*/"


def _payload_js(payload: dict) -> str:
    text = json.dumps(payload, ensure_ascii=False)
    # Keep the payload from closing or confusing the surrounding <script> element.
    return text.replace("</", "<\\/").replace("<!--", "<\\u0021--")


def render_html(payload: dict, ui_dir: Path = UI_DIR) -> str:
    template = (ui_dir / "index.html").read_text(encoding="utf-8")
    parts = {
        STYLE_MARK: (ui_dir / "style.css").read_text(encoding="utf-8"),
        SCRIPT_MARK: (ui_dir / "app.js").read_text(encoding="utf-8"),
        PAYLOAD_MARK: _payload_js(payload),
    }
    for mark in parts:
        if template.count(mark) != 1:
            raise ValueError(f"index.html must contain {mark!r} exactly once")
    # One pass, so inserted text is never scanned for markers again.
    pattern = re.compile("|".join(re.escape(m) for m in parts))
    return pattern.sub(lambda m: parts[m.group(0)], template)


def export_html(payload: dict, out: Path, cards: dict | None = None, yara: dict | None = None,
                rules: dict | None = None) -> None:
    """`cards` ({target: {technique: [card]}}) and `yara` ({technique: [rule]}) are embedded as
    payload["cards"] and payload["yara"] for the API-less page. `rules` ({"yara": [rule], "sigma": [rule]},
    from CardStore.export_rules) is embedded as payload["rules_embedded"], and rules_counts, sigma_coverage,
    sigma_sources and sigma_empty (yara_sources from `yara`) are recomputed from it so every count matches what the page holds. The local data
    folder path is never embedded: the file is meant to be shared."""
    out = Path(out)
    if isinstance(payload.get("app"), dict) and "data_dir" in payload["app"]:
        payload = {**payload, "app": {k: v for k, v in payload["app"].items() if k != "data_dir"}}
    out.parent.mkdir(parents=True, exist_ok=True)
    if cards is not None:
        payload = {**payload, "cards": cards}
    if yara is not None:
        from artemis.store import yara_sources
        payload = {**payload, "yara": yara, "yara_sources": yara_sources(yara)}
    if rules is not None:
        from artemis.store import rule_sources, rules_counts, sigma_summary
        rules = {"yara": list(rules.get("yara") or []), "sigma": list(rules.get("sigma") or [])}
        cov, empty = sigma_summary(rules["sigma"], payload.get("techniques") or [],
                                   payload.get("sigma_not_applicable") or {})
        payload = {**payload, "rules_embedded": rules, "rules_counts": rules_counts(rules),
                   "sigma_coverage": cov, "sigma_empty": empty, "sigma_sources": rule_sources(rules["sigma"])}
    out.write_text(render_html(payload), encoding="utf-8")
