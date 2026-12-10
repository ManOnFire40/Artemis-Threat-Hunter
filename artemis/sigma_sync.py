"""Sigma repository sync: pull rules from SigmaHQ or your own Git repository and flag what changed.

A sync has two steps, so nothing changes until the analyst has seen the difference:
  check  download the repository (an HTTPS archive, or read a local folder) and compare its rules with the last
         sync: new, changed, removed and unchanged rules, keyed by the Sigma rule id (else the file path)
  apply  install the checked rules:
           SigmaHQ           the rules replace Artemis' bundled SigmaHQ rules (a new bundle in the data folder)
           your repository   new and changed rules are stored as your own Sigma rules (My Sigma, editable);
                             rules deleted upstream are removed only when asked

Security: HTTPS only, a token (for a private repository) travels in a request header for that download only and
is never written anywhere; archives are read in memory with size limits and paths are never extracted to disk.
"""
import hashlib
import io
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

from artemis.myhunts import _atomic_write

SYNC_DIR = "sigma-sync"
SIGMAHQ = {"id": "sigmahq", "label": "SigmaHQ", "kind": "github", "url": "https://github.com/SigmaHQ/sigma",
           "branch": "master", "subdir": "rules/windows"}
MAX_ARCHIVE = 300 * 1024 * 1024
MAX_RULE = 512 * 1024
MAX_RULES = 50_000
TIMEOUT = 120
_ID = re.compile(r"^(sigmahq|repo_[a-z0-9_]{1,60})$")
_GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_GITLAB = re.compile(r"^https://gitlab\.com/((?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_BRANCH = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")


class SyncError(Exception):
    """User-facing reason a sync failed."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------- sources

def _clean_subdir(sub: str) -> str:
    sub = (sub or "").strip().strip("/").replace("\\", "/")
    if any(p in ("..", ".") for p in sub.split("/") if p):
        raise SyncError("the folder in the repository must not contain .. or .")
    return sub


def normalize_source(src: dict) -> dict:
    """A validated source: kind github | gitlab | zip (an https archive URL) | folder (a local folder)."""
    if not isinstance(src, dict):
        raise SyncError("a source must be a mapping")
    url = str(src.get("url") or "").strip()
    branch = str(src.get("branch") or "").strip() or "main"
    if not _BRANCH.match(branch) or ".." in branch:
        raise SyncError("the branch name is not valid")
    subdir = _clean_subdir(str(src.get("subdir") or ""))
    label = str(src.get("label") or "").strip()[:80]
    if "@" in urllib.parse.urlsplit(url).netloc:
        raise SyncError("put the token in the token box, not in the address")
    if src.get("kind") == "folder" or (url and not url.lower().startswith(("https://", "http://")) and Path(url).is_absolute()):
        if not Path(url).is_dir():
            raise SyncError("that folder does not exist")
        kind = "folder"
    elif not url.lower().startswith("https://"):
        raise SyncError("use an https:// address (or a local folder)")
    elif _GITHUB.match(url):
        kind = "github"
    elif _GITLAB.match(url):
        kind = "gitlab"
    elif urllib.parse.urlsplit(url).path.lower().endswith(".zip"):
        kind = "zip"
    else:
        raise SyncError("use a github.com or gitlab.com repository address, an https link to a .zip archive, "
                        "or a local folder")
    parts = urllib.parse.urlsplit(url) if kind != "folder" else None
    if parts is not None and (parts.username or parts.password):
        raise SyncError("put the token in the token box, not in the address")
    if not label:
        label = Path(url).name if kind == "folder" else (parts.path.strip("/").removesuffix(".git") or parts.netloc)
    sid = src.get("id")
    if sid != "sigmahq":
        sid = "repo_" + (re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")[:40] or "rules")
    return {"id": sid, "label": label, "kind": kind, "url": url, "branch": branch, "subdir": subdir}


def archive_request(src: dict, token: str | None) -> tuple[str, dict]:
    """(archive URL, headers) for a github / gitlab / zip source. The token goes in a header only."""
    token = (token or "").strip()
    headers = {"User-Agent": "Artemis-Threat-Hunter", "Accept": "application/zip, application/octet-stream, */*"}
    branch = urllib.parse.quote(src["branch"], safe="")
    if src["kind"] == "github":
        owner, repo = _GITHUB.match(src["url"]).groups()
        if token:  # the API serves private repositories; it hands over to codeload with a signed URL
            url = f"https://api.github.com/repos/{owner}/{repo}/zipball/{branch}"
            headers["Authorization"] = f"Bearer {token}"
        else:      # public: straight from codeload (no API rate limit)
            url = f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{urllib.parse.quote(src['branch'], safe='/')}"
    elif src["kind"] == "gitlab":
        project = urllib.parse.quote(_GITLAB.match(src["url"]).group(1), safe="")
        url = f"https://gitlab.com/api/v4/projects/{project}/repository/archive.zip?sha={branch}"
        if token:
            headers["PRIVATE-TOKEN"] = token
    else:
        url = src["url"]
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return url, headers


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects over https only, and drop the credentials when the host changes (GitHub hands the
    archive over to codeload.github.com with a signed URL, which needs none)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise SyncError("the server redirected to a non-https address; refused")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            for h in ("Authorization", "Private-token", "PRIVATE-TOKEN"):
                new.headers.pop(h, None)
                new.unredirected_hdrs.pop(h, None)
        return new


def download(url: str, headers: dict, opener=None, max_bytes: int = MAX_ARCHIVE) -> bytes:
    if not url.lower().startswith("https://"):
        raise SyncError("only https downloads are allowed")
    req = urllib.request.Request(url, headers=headers)
    op = opener or urllib.request.build_opener(_SafeRedirect, urllib.request.HTTPSHandler(
        context=ssl.create_default_context()))
    try:
        with op.open(req, timeout=TIMEOUT) as resp:
            data = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise SyncError(f"the server refused the download ({e.code}): for a private repository enter a "
                            "token that can read it; otherwise a proxy or firewall may block the address") from None
        if e.code == 404:
            raise SyncError("not found (404): check the address and the branch (a private repository also "
                            "answers 404 without a token)") from None
        raise SyncError(f"the server answered HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise SyncError(f"could not reach {urllib.parse.urlsplit(url).netloc} ({e.reason})") from None
    except TimeoutError:
        raise SyncError("the download took too long") from None
    except OSError as e:
        raise SyncError(f"the download failed ({e.strerror or type(e).__name__})") from None
    if len(data) > max_bytes:
        raise SyncError(f"the archive is larger than {max_bytes // (1024 * 1024)} MB")
    return data


# ---------------------------------------------------------------------------------------------- rules

def _keep(rel: str, subdir: str) -> bool:
    rel = rel.replace("\\", "/")
    if not rel.lower().endswith((".yml", ".yaml")):
        return False
    if subdir and not (rel == subdir or rel.startswith(subdir + "/")):
        return False
    return not any(p.startswith(".") for p in rel.split("/"))


def rules_from_zip(data: bytes, subdir: str = "") -> dict[str, str]:
    """{path inside the repository: text} for the YAML files under `subdir`. Read in memory, never extracted."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise SyncError("the download is not a zip archive") from None
    names = [i for i in zf.infolist() if not i.is_dir()]
    # GitHub and GitLab put everything under one top folder (repo-branch/): strip it.
    tops = {i.filename.split("/", 1)[0] for i in names if "/" in i.filename}
    strip = len(tops) == 1 and all("/" in i.filename for i in names)
    out = {}
    for info in names:
        rel = info.filename.split("/", 1)[1] if strip else info.filename
        if not _keep(rel, subdir):
            continue
        if info.file_size > MAX_RULE:
            continue
        if len(out) >= MAX_RULES:
            raise SyncError(f"more than {MAX_RULES} rule files: choose a narrower folder")
        out[rel] = zf.read(info).decode("utf-8", errors="replace")
    return out


def rules_from_folder(folder: str, subdir: str = "") -> dict[str, str]:
    root = Path(folder)
    base = root / subdir if subdir else root
    if not base.is_dir():
        raise SyncError(f"no folder {subdir!r} in {root}")
    out = {}
    for p in sorted(base.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if not _keep(rel, subdir) or p.stat().st_size > MAX_RULE:
            continue
        if len(out) >= MAX_RULES:
            raise SyncError(f"more than {MAX_RULES} rule files: choose a narrower folder")
        out[rel] = p.read_bytes().decode("utf-8", errors="replace")
    return out


def _digest(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def index_rules(files: dict[str, str]) -> dict[str, dict]:
    """{key: {path, title, hash, text}}: the key is the Sigma rule id, else 'path:<path>'. A file that is not a
    single Sigma rule (a config, a multi-document file) is left out."""
    out = {}
    for path, text in sorted(files.items()):
        try:
            rule = yaml.safe_load(text)
        except Exception:
            continue
        if not isinstance(rule, dict) or "detection" not in rule or "logsource" not in rule:
            continue
        key = str(rule.get("id")) if rule.get("id") else f"path:{path}"
        if key in out:
            key = f"path:{path}"
        out[key] = {"path": path, "title": str(rule.get("title") or Path(path).stem)[:200],
                    "hash": _digest(text), "text": text}
    return out


def diff(previous: dict[str, dict], current: dict[str, dict]) -> dict:
    """New, changed and removed rules (key, title, path; changed ones also the old path when it moved)."""
    new, changed, removed, same = [], [], [], 0
    for key, r in current.items():
        old = previous.get(key)
        if old is None:
            new.append({"key": key, "title": r["title"], "path": r["path"]})
        elif old.get("hash") != r["hash"]:
            changed.append({"key": key, "title": r["title"], "path": r["path"],
                            "old_path": old.get("path") if old.get("path") != r["path"] else None})
        else:
            same += 1
    for key, old in previous.items():
        if key not in current:
            removed.append({"key": key, "title": old.get("title") or key, "path": old.get("path") or ""})
    by = lambda x: x["path"]  # noqa: E731
    return {"new": sorted(new, key=by), "changed": sorted(changed, key=by), "removed": sorted(removed, key=by),
            "unchanged": same}


# ---------------------------------------------------------------------------------------------- state

def sync_dir(base: Path) -> Path:
    return Path(base) / SYNC_DIR


def _state_path(base: Path, sid: str) -> Path:
    if not _ID.match(sid or ""):
        raise SyncError("unknown source")
    return sync_dir(base) / f"{sid}.json"


def load_state(base: Path, sid: str) -> dict:
    p = _state_path(base, sid)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(base: Path, src: dict, rules: dict[str, dict], extra: dict | None = None) -> dict:
    state = {"source": {k: src[k] for k in ("id", "label", "kind", "url", "branch", "subdir")},
             "synced": _now(), "rules": {k: {"path": r["path"], "title": r["title"], "hash": r["hash"]}
                                         for k, r in rules.items()}}
    state.update(extra or {})
    _atomic_write(_state_path(base, src["id"]), json.dumps(state, ensure_ascii=False) + "\n")
    return state


def list_sources(base: Path | None) -> list[dict]:
    """SigmaHQ first, then the saved repositories, each with its last sync time and rule count."""
    out = []
    if base is None:
        return [{**SIGMAHQ, "synced": None, "rule_count": 0}]
    st = load_state(base, "sigmahq")
    out.append({**SIGMAHQ, "synced": st.get("synced"), "rule_count": len(st.get("rules") or {})})
    d = sync_dir(base)
    if d.is_dir():
        for p in sorted(d.glob("repo_*.json")):
            st = load_state(base, p.stem)
            src = st.get("source")
            if isinstance(src, dict):
                out.append({**src, "synced": st.get("synced"), "rule_count": len(st.get("rules") or {})})
    return out


def synced_hashes(base: Path, exclude: str | None = None) -> dict[str, str]:
    """{Sigma id: hash of the text installed} for the rules every synced repository (but `exclude`) installed
    as the analyst's own rules."""
    out = {}
    d = sync_dir(base)
    if d.is_dir():
        for p in d.glob("repo_*.json"):
            if p.stem != exclude:
                for k, r in (load_state(base, p.stem).get("rules") or {}).items():
                    out.setdefault(k, (r or {}).get("hash"))
    return out


def keys_in_other_repos(base: Path, sid: str) -> set[str]:
    """Sigma ids that another synced repository also installed. Sigma ids are global, so two repositories (a
    fork, a copy) can ship the same rule; it is stored once, and removing it from one source must not delete it
    while another still has it."""
    return {k for k in synced_hashes(base, sid) if not k.startswith("path:")}


def text_hash(text: str) -> str:
    return _digest(text)


def sigmahq_bundle_path(base: Path | None) -> Path | None:
    if base is None:
        return None
    p = sync_dir(base) / "sigmahq_bundle.json"
    return p if p.is_file() else None


def bundled_sigmahq_state(bundle_path: Path) -> dict[str, dict]:
    """The rules of Artemis' own SigmaHQ bundle, as a 'previous sync' for the first SigmaHQ check."""
    try:
        data = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for r in data.get("rules") or []:
        text = r.get("text") or ""
        try:
            rid = (yaml.safe_load(text) or {}).get("id")
        except Exception:
            rid = None
        key = str(rid) if rid else f"path:{r.get('rule_id')}"
        out[key] = {"path": r.get("reference") or "", "title": r.get("title") or "", "hash": _digest(text)}
    return out
