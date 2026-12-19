"""Offline content bundle for air-gapped SOCs: everything Artemis downloads, packed on a connected machine and
applied on one with no internet.

The bundle is one .zip (format artemis-offline/1):
  manifest.json            what is inside, when and where it was built, the SHA-256 of every file, and an
                           optional HMAC-SHA256 signature made with a passphrase the two sides share
  sigma-sync/...           synced Sigma repositories (rules and their state)
  yara-sync/...            the YARA Forge package
  intel/pack.json.gz       the Intel feed (CVEs, KEV, EPSS, ATT&CK groups, news, campaigns), see intel_store.pack_export
  malware/...              malware analysis reports and their article text
  threat-actors/...        imported threat actor profiles (Group-IB and others)

Import checks every hash (and the signature when a passphrase is given) before anything is written, shows what
the bundle holds, and then writes only the parts the analyst picks. Paths inside the zip are checked so a bundle
can never write outside the data folder. No key, token or password is ever put in a bundle."""
import hashlib
import hmac
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from artemis import intel_store

FORMAT = "artemis-offline/1"
PARTS = {
    "sigma": ("sigma-sync", "Synced Sigma rules"),
    "yara": ("yara-sync", "YARA Forge rules"),
    "intel": ("intel", "Intel feed (CVEs, KEV, EPSS, ATT&CK, news, campaigns)"),
    "malware": ("malware", "Malware analysis reports"),
    "actors": ("threat-actors", "Imported threat actor profiles"),
}
_SKIP = {"config.json", "state.json"}   # per-machine settings and source state never travel
MAX_BUNDLE = 2 * 1024 * 1024 * 1024
MAX_FILES = 200_000


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def available(base) -> dict:
    """{part: {label, files, bytes}} of what this data folder can put in a bundle."""
    out = {}
    for part, (folder, label) in PARTS.items():
        if part == "intel":
            d = Path(base) / "intel"
            n = 1 if (d / "items.json").is_file() or (d / "cves.json").is_file() else 0
            out[part] = {"label": label, "files": n, "bytes": sum(f.stat().st_size for f in d.rglob("*") if f.is_file()) if n else 0}
            continue
        files = _files(Path(base) / folder)
        out[part] = {"label": label, "files": len(files), "bytes": sum(f.stat().st_size for f in files)}
    return out


def _files(d: Path) -> list:
    if not d.is_dir():
        return []
    return [f for f in sorted(d.rglob("*")) if f.is_file() and f.name not in _SKIP and not f.name.endswith(".tmp")]


def _sign(manifest: dict, passphrase: str) -> str:
    body = json.dumps({k: v for k, v in manifest.items() if k != "signature"}, sort_keys=True).encode()
    key = hashlib.sha256(("artemis-offline|" + passphrase).encode()).digest()
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def build(base, parts: list, passphrase: str = "", note: str = "", version: str = "") -> bytes:
    parts = [p for p in parts or [] if p in PARTS]
    if not parts:
        raise ValueError("choose at least one kind of content")
    buf = io.BytesIO()
    files = {}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for part in parts:
            folder = PARTS[part][0]
            if part == "intel":
                data = intel_store.pack_export(base)
                name = "intel/pack.json.gz"
                z.writestr(name, data)
                files[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "part": part}
                continue
            for f in _files(Path(base) / folder):
                rel = f.relative_to(base).as_posix()
                data = f.read_bytes()
                z.writestr(rel, data)
                files[rel] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "part": part}
        manifest = {"format": FORMAT, "created": _now(), "artemis": version, "note": str(note or "")[:500],
                    "parts": parts, "files": files}
        if passphrase:
            manifest["signature"] = _sign(manifest, passphrase)
        z.writestr("manifest.json", json.dumps(manifest, indent=1))
    return buf.getvalue()


def _safe(rel: str) -> bool:
    p = PurePosixPath(rel)
    return bool(rel) and not p.is_absolute() and ".." not in p.parts and "\\" not in rel and ":" not in rel


def open_bundle(data: bytes, passphrase: str = "") -> dict:
    """Verify a bundle. Returns {manifest, parts: {part: {label, files, bytes}}, signed, verified}. Raises on a bad bundle."""
    if len(data) > MAX_BUNDLE:
        raise ValueError("the bundle is larger than 2 GB")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        manifest = json.loads(z.read("manifest.json"))
    except Exception:
        raise ValueError("not an Artemis offline bundle (no manifest.json)") from None
    if manifest.get("format") != FORMAT:
        raise ValueError("not an Artemis offline bundle (format artemis-offline/1)")
    files = manifest.get("files") or {}
    if len(files) > MAX_FILES:
        raise ValueError("the bundle lists too many files")
    names = set(z.namelist()) - {"manifest.json"}
    if names != set(files):
        raise ValueError("the bundle's files do not match its manifest: it was changed after it was built")
    total = 0
    for rel, meta in files.items():
        if not _safe(rel) or meta.get("part") not in PARTS or not rel.startswith(PARTS[meta["part"]][0] + "/"):
            raise ValueError(f"refused: {rel} would be written outside its folder")
        info = z.getinfo(rel)
        total += info.file_size
        if total > MAX_BUNDLE * 4:
            raise ValueError("the bundle unpacks to too much data")
        if hashlib.sha256(z.read(rel)).hexdigest() != meta.get("sha256"):
            raise ValueError(f"{rel} does not match its SHA-256 in the manifest: the bundle is damaged or was changed")
    signed = bool(manifest.get("signature"))
    verified = False
    if passphrase:
        if not signed:
            raise ValueError("this bundle is not signed, but a passphrase was given")
        if not hmac.compare_digest(_sign(manifest, passphrase), manifest["signature"]):
            raise ValueError("the signature does not match: wrong passphrase, or the bundle was changed")
        verified = True
    parts = {}
    for rel, meta in files.items():
        p = parts.setdefault(meta["part"], {"label": PARTS[meta["part"]][1], "files": 0, "bytes": 0})
        p["files"] += 1
        p["bytes"] += meta.get("bytes") or 0
    return {"manifest": {k: v for k, v in manifest.items() if k != "files"}, "parts": parts, "signed": signed,
            "verified": verified}


def apply(base, data: bytes, parts: list | None = None, passphrase: str = "") -> dict:
    info = open_bundle(data, passphrase)
    want = set(parts or info["parts"])
    z = zipfile.ZipFile(io.BytesIO(data))
    manifest = json.loads(z.read("manifest.json"))
    done = {}
    base = Path(base).resolve()
    for rel, meta in manifest["files"].items():
        part = meta["part"]
        if part not in want:
            continue
        if part == "intel":
            done["intel"] = intel_store.pack_import(base, z.read(rel))
            continue
        target = (base / rel).resolve()
        if base not in target.parents:
            raise ValueError(f"refused: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_bytes(z.read(rel))
        tmp.replace(target)
        done[part] = done.get(part, 0) + 1 if isinstance(done.get(part, 0), int) else done[part]
    return {"applied": done, "created": info["manifest"].get("created"), "verified": info["verified"]}
