"""Industries and countries an Intel item is about, for the "My industry" and "My region" filters.

A word list (content/intel_targets.yaml) is matched in the item's text and in the "targets" line of the threat actors
it names. A country named as the attacker's origin ("Russian state hackers", "Chinese-nexus") is not counted as a
target. A match is a lead to look at, not proof of who was targeted.
"""
import re
from functools import lru_cache
from pathlib import Path

import yaml

_ORIGIN_AFTER = re.compile(r"^[\s-]*(?:state(?:[\s-]*(?:sponsored|backed|linked))?|government[\s-]*backed|nexus|linked|backed|"
                           r"sponsored|aligned|speaking|based|affiliated|origin|threat|apt|hackers?|hacking|actors?|"
                           r"groups?|operators?|intelligence|military|cyber[\s-]*(?:espionage|actors?|spies))\b", re.I)


@lru_cache(maxsize=4)
def load(content_dir: str) -> dict:
    path = Path(content_dir) / "intel_targets.yaml"
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else {}
    sectors = {}
    for sid, s in (raw.get("sectors") or {}).items():
        words = [str(w).lower() for w in s.get("words") or [] if str(w).strip()]
        sectors[sid] = {"id": sid, "label": s.get("label") or sid, "rx": _rx(words)}
    regions = dict(raw.get("regions") or {})
    countries = {}
    for code, row in (raw.get("countries") or {}).items():
        code = _code(code)
        name, region, words = row[0], row[1], [str(w).lower() for w in (row[2] if len(row) > 2 else [])]
        countries[str(code)] = {"code": str(code), "name": name, "region": region,
                                "rx": _rx([name.lower()] + words)}
    return {"sectors": sectors, "regions": regions, "countries": countries}


def _code(key) -> str:
    """YAML 1.1 reads a bare NO (Norway), ON or YES key as a boolean: turn it back into the country code."""
    if key is False:
        return "NO"
    if key is True:
        return "YES"
    return str(key)


def _rx(words: list[str]):
    if not words:
        return None
    words = sorted(set(words), key=len, reverse=True)
    return re.compile(r"(?<![\w.])(" + "|".join(re.escape(w) for w in words) + r")(?![\w])", re.I)


def catalog(content_dir) -> dict:
    """The lists the Settings window offers (no regexes)."""
    t = load(str(content_dir))
    return {"sectors": [{"id": s["id"], "label": s["label"]} for s in t["sectors"].values()],
            "regions": [{"id": k, "label": v} for k, v in t["regions"].items()],
            "countries": sorted(({"code": c["code"], "name": c["name"], "region": c["region"]}
                                 for c in t["countries"].values()), key=lambda c: c["name"])}


def find(content_dir, text: str, actor_targets: list[str] | None = None) -> tuple[list[str], list[str]]:
    """(sector ids, country codes) the text and the named actors' target lines mention."""
    t = load(str(content_dir))
    text = text or ""
    blob = text + "\n" + "\n".join(actor_targets or [])
    sectors = [sid for sid, s in t["sectors"].items() if s["rx"] is not None and s["rx"].search(blob)]
    countries = []
    for code, c in t["countries"].items():
        rx = c["rx"]
        if rx is None:
            continue
        for m in rx.finditer(text):
            if not _ORIGIN_AFTER.match(text[m.end():m.end() + 40]):
                countries.append(code)
                break
    return sectors, countries


def matches(item: dict, my_sectors: list[str], my_countries: list[str], my_regions: list[str], content_dir) -> dict:
    """Which of the analyst's industries and places an item mentions: {"sectors": [...labels], "places": [...]}."""
    t = load(str(content_dir))
    secs = [t["sectors"][s]["label"] for s in item.get("sectors") or [] if s in (my_sectors or []) and s in t["sectors"]]
    places = []
    for code in item.get("countries") or []:
        c = t["countries"].get(code)
        if not c:
            continue
        if code in (my_countries or []) or c["region"] in (my_regions or []):
            places.append(c["name"])
    return {"sectors": secs, "places": places}
