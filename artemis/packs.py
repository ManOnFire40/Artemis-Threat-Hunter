"""Hunt packs: share your hunts, rules, SIEM environments and campaigns with the team as one file.

A pack is one YAML file:

  format: artemis-pack/1
  pack: {name, author, description, created}
  hunts: [...]             # the same entries as an artemis-hunts/1 file
  yara: [...]              # {technique_id, text}
  sigma: [...]             # {rule_id, text, techniques, author, created, modified}
  siem_environments: [...] # Connect SIEM environment profiles (never a token: tokens are never stored)
  campaigns: [...]         # campaigns with their technique list (and, if chosen, their progress)

contents()  what the data folder holds, per section, for the export picker
build()     a pack from the chosen items
read()      a pack (or an older artemis-hunts/1 file) from text, with a preview that marks duplicates
install()   the chosen items of a pack into the data folder: skip, replace or keep_both on duplicates
"""
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis import campaigns as campmod
from artemis import myhunts
from artemis.mysigma import export_sigma_entries, import_sigma
from artemis.siem import PROFILE_PREFIX
from artemis.siem import profile as siem_profile
from artemis.versions import validate_target

FORMAT = "artemis-pack/1"
HUNTS_FORMAT = myhunts.FORMAT
SECTIONS = ("hunts", "yara", "sigma", "siem_environments", "campaigns")
SECTION_LABELS = {"hunts": "Hunts", "yara": "YARA rules", "sigma": "Sigma rules",
                  "siem_environments": "SIEM environments", "campaigns": "Campaigns"}
DUP_MODES = ("skip", "replace", "keep_both")
MAX_BYTES = 50 * 1024 * 1024
_PROFILE_ID = re.compile(PROFILE_PREFIX + r"[a-z0-9_]{1,80}$")
# Keys that must never travel in a pack, wherever they appear in an environment profile.
_SECRET_KEYS = re.compile(r"(token|password|passwd|secret|api[_-]?key|authorization|cookie)$", re.I)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(v, limit: int) -> str:
    return v.strip()[:limit] if isinstance(v, str) else ""


def _dirs(data_dir: Path) -> dict:
    d = Path(data_dir)
    return {"hunts": d / "my-hunts", "yara": d / "my-yara", "sigma": d / "my-sigma"}


def _yara_names(text: str) -> list[str]:
    from artemis.yara import parse_yara
    try:
        return [r.name for r in parse_yara(text, "mine")[0]]
    except Exception:
        return []


def _strip_secrets(obj):
    """A copy without any secret-looking key. Profiles never hold one; this keeps a hand-edited file honest."""
    if isinstance(obj, dict):
        return {k: _strip_secrets(v) for k, v in obj.items() if not (isinstance(k, str) and _SECRET_KEYS.search(k))}
    if isinstance(obj, list):
        return [_strip_secrets(v) for v in obj]
    return obj


def _share_profile(prof: dict, keep_addresses: bool) -> dict:
    out = _strip_secrets(prof)
    env = dict(out.get("environment") or {})
    if not keep_addresses:
        env.pop("url", None)
        env.pop("inventory", None)
    out["environment"] = env
    return out


def _all_entries(data_dir: Path) -> dict:
    dirs = _dirs(data_dir)
    out = {
        "hunts": myhunts.export_hunt_entries(dirs["hunts"]),
        "yara": myhunts.export_yara_entries(dirs["yara"]),
        "sigma": export_sigma_entries(dirs["sigma"]) if dirs["sigma"].is_dir() else [],
        "siem_environments": [],
        "campaigns": [],
    }
    for p in siem_profile.list_profiles(data_dir):
        if p.get("error"):
            continue
        try:
            out["siem_environments"].append(siem_profile.load_profile(data_dir, p["id"]))
        except Exception:
            continue
    for c in campmod.list_all(data_dir)[0]:
        try:
            out["campaigns"].append(campmod.load(data_dir, c["id"]))
        except Exception:
            continue
    return out


def _key(section: str, e: dict) -> str:
    if section == "hunts":
        return str(e.get("hunt_id") or "")
    if section == "yara":
        return str(e.get("technique_id") or "")
    if section == "sigma":
        return str(e.get("rule_id") or "")
    return str(e.get("id") or "")


def _item(section: str, e: dict) -> dict:
    """The picker row of one entry: key, label and a short detail line."""
    key = _key(section, e)
    if section == "hunts":
        raw = e.get("raw_queries") if isinstance(e.get("raw_queries"), dict) else {}
        how = (f"{len(raw)} platform quer{'ies' if len(raw) != 1 else 'y'}" if e.get("mode") == "raw"
               else "built for every platform")
        return {"key": key, "label": str(e.get("title") or key),
                "detail": " · ".join(x for x in (str(e.get("technique_id") or ""), how) if x)}
    if section == "yara":
        names = _yara_names(e.get("text") or "")
        return {"key": key, "label": f"{key}: " + (", ".join(names[:4]) or "rules") + (" …" if len(names) > 4 else ""),
                "detail": f"{len(names)} rule{'s' if len(names) != 1 else ''}", "names": names}
    if section == "sigma":
        m = re.search(r"^title:\s*(.+)$", e.get("text") or "", re.M)
        return {"key": key, "label": (m.group(1).strip().strip("'\"") if m else key),
                "detail": ", ".join(e.get("techniques") or [])}
    if section == "siem_environments":
        env = e.get("environment") or {}
        return {"key": key, "label": str(e.get("label") or key),
                "detail": " · ".join(x for x in (env.get("platform"), env.get("built")) if x)}
    techs = e.get("techniques") or []
    return {"key": key, "label": str(e.get("name") or key),
            "detail": " · ".join(x for x in (e.get("actor"), f"{len(techs)} techniques") if x)}


def contents(data_dir: Path) -> dict:
    """{section: [item]} of everything the data folder can share."""
    entries = _all_entries(data_dir)
    return {s: [_item(s, e) for e in entries[s]] for s in SECTIONS}


def build(data_dir: Path, meta: dict | None, selection: dict | None, *, keep_addresses: bool = False,
          keep_progress: bool = False) -> tuple[dict, dict]:
    """(pack document, counts per section). selection: {section: [keys]}; a missing section shares nothing, and
    None shares everything. keep_addresses keeps an environment's server address and discovery inventory;
    keep_progress keeps a campaign's statuses and notes (otherwise each technique goes back to To do)."""
    meta = meta or {}
    entries = _all_entries(data_dir)
    doc = {"format": FORMAT, "pack": {
        "name": _text(meta.get("name"), 120) or "Artemis hunt pack",
        "author": _text(meta.get("author"), 120),
        "description": _text(meta.get("description"), 4000),
        "created": _now(),
    }}
    counts = {}
    for s in SECTIONS:
        want = None if selection is None else set((selection or {}).get(s) or [])
        chosen = [e for e in entries[s] if want is None or _key(s, e) in want]
        if s == "siem_environments":
            chosen = [_share_profile(e, keep_addresses) for e in chosen]
        elif s == "campaigns":
            chosen = [_share_campaign(e, keep_progress) for e in chosen]
        doc[s] = chosen
        counts[s] = len(chosen)
    if not any(counts.values()):
        raise ValueError("choose at least one item to share")
    return doc, counts


def _share_campaign(c: dict, keep_progress: bool) -> dict:
    out = {k: c.get(k) for k in ("id", "name", "actor", "reference", "description")}
    if keep_progress:
        out["techniques"] = [{k: t.get(k) for k in ("id", "status", "note", "platform", "updated")}
                             for t in c.get("techniques") or []]
    else:
        out["techniques"] = [{"id": t.get("id")} for t in c.get("techniques") or []]
    return out


def dump(doc: dict) -> str:
    return ("# Artemis hunt pack. Import it in Artemis: Settings > Share hunt pack > Import.\n"
            + myhunts._dump(doc))


# ---------------------------------------------------------------- reading a pack

def parse(text: str) -> dict:
    """The pack document from a file's text. An artemis-hunts/1 file (Export my hunts) reads as a pack."""
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise ValueError("the file is larger than 50 MB")
    try:
        doc = yaml.safe_load(text)
    except Exception as e:
        raise ValueError("not a YAML file: " + (str(e).splitlines() or [type(e).__name__])[0])
    if not isinstance(doc, dict) or doc.get("format") not in (FORMAT, HUNTS_FORMAT):
        raise ValueError(f"not an Artemis hunt pack ({FORMAT}) or hunts file ({HUNTS_FORMAT})")
    out = {"format": doc["format"], "pack": doc.get("pack") if isinstance(doc.get("pack"), dict) else {}}
    for s in SECTIONS:
        v = doc.get(s)
        if v is None:
            v = []
        if not isinstance(v, list):
            raise ValueError(f"{s}: expected a list")
        out[s] = [e for e in v if isinstance(e, dict)]
    if out["format"] == HUNTS_FORMAT:
        out["siem_environments"], out["campaigns"] = [], []
    return out


def preview(data_dir: Path, doc: dict) -> dict:
    """What installing would do: per section, the items, each marked duplicate when the data folder already has it."""
    dirs = _dirs(data_dir)
    stored_hunts = myhunts.stored_hunt_ids(dirs["hunts"])
    stored_yara = {}
    for e in myhunts.export_yara_entries(dirs["yara"]):
        stored_yara[e["technique_id"]] = set(_yara_names(e["text"]))
    stored_sigma = {e["rule_id"] for e in export_sigma_entries(dirs["sigma"])} if dirs["sigma"].is_dir() else set()
    stored_env = {p["id"] for p in siem_profile.list_profiles(data_dir)}
    stored_camp = {c["id"] for c in campmod.list_all(data_dir)[0]}
    sections = {}
    for s in SECTIONS:
        rows = []
        for e in doc.get(s) or []:
            it = _item(s, e)
            k = it["key"]
            if s == "hunts":
                dup = k in stored_hunts
            elif s == "yara":
                dup = bool(set(it.get("names") or []) & stored_yara.get(k, set()))
            elif s == "sigma":
                dup = k in stored_sigma
            elif s == "siem_environments":
                dup = k in stored_env
            else:
                dup = k in stored_camp
            it["duplicate"] = dup
            it.pop("names", None)
            rows.append(it)
        sections[s] = rows
    p = doc.get("pack") or {}
    return {"format": doc.get("format"),
            "pack": {k: _text(p.get(k), 4000) for k in ("name", "author", "description", "created")},
            "sections": sections,
            "duplicates": sum(1 for rows in sections.values() for r in rows if r["duplicate"])}


# ---------------------------------------------------------------- installing

def install(data_dir: Path, doc: dict, selection: dict | None, on_duplicate: str, *,
            known_targets: set | None = None) -> dict:
    """Install the chosen items. Returns counts per section, the duplicates met and the entries not installed."""
    if on_duplicate not in DUP_MODES:
        raise ValueError(f"on_duplicate must be one of {DUP_MODES}")
    data_dir = Path(data_dir)

    def chosen(s):
        want = None if selection is None else set((selection or {}).get(s) or [])
        return [e for e in doc.get(s) or [] if want is None or _key(s, e) in want]

    dirs = _dirs(data_dir)
    sub = {"hunts": chosen("hunts"), "yara": chosen("yara"), "sigma": chosen("sigma")}
    res = myhunts.import_doc(dirs["hunts"], sub, on_duplicate, known_targets=known_targets,
                             yara_dir=dirs["yara"], sigma_dir=dirs["sigma"])
    out = {"installed": {"hunts": res["imported"], "yara": res["yara_imported"], "sigma": res["sigma_imported"],
                         "siem_environments": 0, "campaigns": 0},
           "duplicates": {"hunts": len(res["duplicates"]), "yara": len(res["yara_duplicates"]),
                          "sigma": len(res["sigma_duplicates"]), "siem_environments": 0, "campaigns": 0},
           "errors": list(res["errors"])}
    stored_env = {p["id"] for p in siem_profile.list_profiles(data_dir)}
    for e in chosen("siem_environments"):
        pid = str(e.get("id") or "")
        try:
            if not _PROFILE_ID.match(pid):
                raise ValueError("bad environment id")
            prof = _strip_secrets(e)
            if pid in stored_env:
                out["duplicates"]["siem_environments"] += 1
                if on_duplicate == "skip":
                    continue
                if on_duplicate == "keep_both":
                    n = 2
                    while f"{pid[:76]}_{n}" in stored_env:
                        n += 1
                    prof["id"] = f"{pid[:76]}_{n}"
                    prof["label"] = f"{prof.get('label') or pid} ({n})"
            validate_target(prof, prof["id"] + ".yaml")
            siem_profile.save_profile(data_dir, prof)
            stored_env.add(prof["id"])
            out["installed"]["siem_environments"] += 1
        except Exception as exc:
            out["errors"].append(f"environment {pid or '?'}: {(str(exc).splitlines() or ['invalid'])[0]}")
    for e in chosen("campaigns"):
        cid = str(e.get("id") or "")
        try:
            out["installed"]["campaigns"] += _install_campaign(data_dir, e, on_duplicate, out)
        except Exception as exc:
            out["errors"].append(f"campaign {e.get('name') or cid or '?'}: {exc}")
    return out


def _install_campaign(data_dir: Path, e: dict, on_duplicate: str, out: dict) -> int:
    cid = e.get("id") if isinstance(e.get("id"), str) and campmod._ID.match(e.get("id")) else None
    exists = bool(cid) and campmod._path(data_dir, cid).is_file()
    if exists:
        out["duplicates"]["campaigns"] += 1
        if on_duplicate == "skip":
            return 0
        if on_duplicate == "keep_both":
            cid = None
    camp = campmod.validate(e)
    camp["id"] = cid or f"cmp_{campmod._slug(camp['name'])}_{uuid.uuid4().hex[:6]}"
    myhunts._atomic_write(campmod._path(data_dir, camp["id"]), json.dumps(camp, indent=2, ensure_ascii=False) + "\n")
    return 1
