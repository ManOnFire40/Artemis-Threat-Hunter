"""YARA Forge sync: pull the latest YARA Forge release and show what changed before installing it.

Like the Sigma sync, it has two steps:
  check  download the release package (core, extended or full) over https and compare its rules, by rule name,
         with the last sync (or, the first time, with the YARA Forge rules built into Artemis)
  apply  write the package's .yar files to <data>/yara-sync/forge/ and build a bundle there with the same
         converter the build uses; that bundle replaces the built-in YARA Forge rules. Your own YARA rules
         (My YARA) and the curated rules are never touched. forget() goes back to the built-in rules.
"""
import io
import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write
from artemis.sigma_sync import SyncError, _digest, download
from artemis.yara import build_yara_bundle, parse_yara

SYNC_DIR = "yara-sync"
SOURCE_ID = "yara-forge"
RELEASES = "https://github.com/YARAHQ/yara-forge/releases"
PACKAGES = {
    "core": "Core: high accuracy, low false positives (the set built into Artemis)",
    "extended": "Extended: more rules, a few more false positives",
    "full": "Full: every rule YARA Forge ships, including noisy ones",
}
MAX_ARCHIVE = 150 * 1024 * 1024
MAX_FILE = 100 * 1024 * 1024


def package_url(package: str) -> str:
    if package not in PACKAGES:
        raise SyncError(f"unknown package {package!r} (core, extended or full)")
    return f"{RELEASES}/latest/download/yara-forge-rules-{package}.zip"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sync_dir(base: Path) -> Path:
    return Path(base) / SYNC_DIR


def bundle_path(base: Path | None) -> Path | None:
    """The synced bundle, when there is one: it wins over the built-in YARA Forge rules."""
    if base is None:
        return None
    p = sync_dir(base) / "yara_forge_bundle.json"
    return p if p.is_file() else None


def files_from_zip(data: bytes) -> dict[str, str]:
    """{name: text} of the .yar / .yara files in a release package, read in memory (never extracted)."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise SyncError("the download is not a zip archive") from None
    out = {}
    for info in zf.infolist():
        name = info.filename.replace("\\", "/")
        if info.is_dir() or not name.lower().endswith((".yar", ".yara")):
            continue
        if any(p in ("..", "") or p.startswith(".") for p in name.split("/")):
            continue
        if info.file_size > MAX_FILE:
            raise SyncError(f"{name} is larger than {MAX_FILE // (1024 * 1024)} MB")
        out[Path(name).name] = zf.read(info).decode("utf-8", errors="replace")
    if not out:
        raise SyncError("no YARA rule file in the package")
    return out


def index_rules(files: dict[str, str]) -> dict[str, dict]:
    """{rule name: {path, title, hash}} for every rule that parses."""
    out = {}
    for name, text in sorted(files.items()):
        rules, _ = parse_yara(text, "yara-forge")
        for r in rules:
            out[r.name] = {"path": name, "title": r.name, "hash": _digest(r.own_text or r.text)}
    return out


def bundled_state(bundle: Path) -> dict[str, dict]:
    """The YARA Forge rules of a bundle (the built-in one), as a 'previous sync' for the first check."""
    try:
        data = json.loads(Path(bundle).read_text(encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for r in data.get("rules") or []:
        if r.get("source") != "yara-forge" or not r.get("name"):
            continue
        out[r["name"]] = {"path": "", "title": r["name"], "hash": _digest(r.get("own_text") or r.get("text") or "")}
    return out


def _state_path(base: Path) -> Path:
    return sync_dir(base) / "state.json"


def load_state(base: Path | None) -> dict:
    if base is None:
        return {}
    try:
        data = json.loads(_state_path(base).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def info(base: Path | None) -> dict:
    """What is installed now: the synced package and when, or the built-in rules."""
    st = load_state(base)
    return {"synced": st.get("synced"), "package": st.get("package"), "rule_count": st.get("rule_count"),
            "packages": [{"id": k, "label": v} for k, v in PACKAGES.items()]}


def check(base: Path, package: str, builtin_bundle: Path, opener=None) -> tuple[dict, dict]:
    """(answer for the UI, pending install). Downloads the package; nothing is written."""
    url = package_url(package)
    files = files_from_zip(download(url, {"User-Agent": "Artemis-Threat-Hunter",
                                           "Accept": "application/zip, application/octet-stream, */*"},
                                    opener=opener, max_bytes=MAX_ARCHIVE))
    current = index_rules(files)
    if not current:
        raise SyncError("no YARA rule in the package could be read")
    st = load_state(base)
    first = st.get("rules") is None
    previous = st.get("rules") if not first else bundled_state(builtin_bundle)
    from artemis.sigma_sync import diff
    d = diff(previous or {}, current)
    answer = {"source": {"id": SOURCE_ID, "label": f"YARA Forge ({package})", "url": url, "package": package},
              "diff": d, "total": len(current), "first": first, "synced": st.get("synced"),
              "previous_package": st.get("package")}
    return answer, {"package": package, "files": files, "rules": current}


def apply(base: Path, pending: dict, keyword_map: Path, catalog_ids: set | None) -> dict:
    """Install a checked package: its files and a bundle in the data folder. Returns counts and dropped rules."""
    folder = sync_dir(base) / "forge"
    tmp = sync_dir(base) / "forge.new"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    paths = []
    for name, text in sorted(pending["files"].items()):
        dest = (tmp / Path(name).name).resolve()
        if tmp.resolve() != dest.parent:
            continue  # never write outside the folder
        dest.write_text(text, encoding="utf-8", newline="")
        paths.append(dest)
    bundle = build_yara_bundle(paths, keyword_map, catalog_ids, None)
    if not bundle["rule_count"]:
        shutil.rmtree(tmp)
        raise SyncError("no rule of the package passed the checks; nothing was installed")
    _atomic_write(sync_dir(base) / "yara_forge_bundle.json", json.dumps(bundle, ensure_ascii=False))
    if folder.exists():
        shutil.rmtree(folder)
    tmp.rename(folder)
    _atomic_write(_state_path(base), json.dumps({
        "package": pending["package"], "synced": _now(), "rule_count": bundle["rule_count"],
        "rules": {k: {kk: v[kk] for kk in ("path", "title", "hash")} for k, v in pending["rules"].items()},
    }, ensure_ascii=False))
    return {"installed": bundle["rule_count"], "mapped": bundle["mapped_count"],
            "skipped": [[n, r] for n, r in bundle["dropped"][:200]]}


def forget(base: Path) -> None:
    """Back to the YARA Forge rules built into Artemis."""
    d = sync_dir(base)
    if d.is_dir():
        shutil.rmtree(d)
