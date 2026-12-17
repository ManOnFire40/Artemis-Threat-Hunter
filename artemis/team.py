"""Team mode: share cases, hunts and rules with the team through a shared folder or a Git repository, with a
history of every change.

The shared folder can be a network share, a synced folder (OneDrive, SharePoint, Dropbox) or a Git working copy.
It holds one sub-folder per kind of item (cases/, hunts/, sigma/, yara/, rule-library/, campaigns/) with the same
files Artemis keeps in its own data folder, and HISTORY.jsonl: one line per change (who, when, what, which item).

Sync compares each file with the version seen at the last sync (its SHA-256, kept in <data>/team.json):
  changed only here       -> published to the shared folder
  changed only there      -> pulled into this Artemis
  changed on both sides   -> a conflict: nothing is overwritten until the analyst keeps theirs or takes the team's
Deleting a file is never propagated: a deleted item comes back at the next sync unless it is deleted on both sides.

Git mode adds: git pull --ff-only before the sync, then git add + git commit with the analyst's name after it, and a
git push when the analyst asks for it (Artemis never pushes on its own). Git must be installed.
"""
import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from artemis.myhunts import _atomic_write

CONFIG = "team.json"
HISTORY = "HISTORY.jsonl"
MARKER = "ARTEMIS-TEAM.txt"
KINDS = {  # shared sub-folder: (local folder in the data dir, label, file suffixes)
    "cases": ("my-cases", "Cases", (".json",)),
    "hunts": ("my-hunts", "My hunts", (".yaml", ".yml")),
    "sigma": ("my-sigma", "My Sigma rules", (".yml",)),   # not index.yaml: teammates' rules load from their tags
    "yara": ("my-yara", "My YARA rules", (".yar", ".yara")),
    "rule-library": ("vendor-rules", "Rule library", (".json",)),
    "campaigns": ("my-campaigns", "Campaigns", (".json",)),
}
DEFAULT_KINDS = ("cases", "hunts", "sigma", "yara", "rule-library", "campaigns")
MAX_FILE = 20 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_config(base) -> dict:
    try:
        cfg = json.loads((Path(base) / CONFIG).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cfg = {}
    return {"folder": cfg.get("folder") or "", "mode": cfg.get("mode") if cfg.get("mode") in ("folder", "git") else "folder",
            "name": cfg.get("name") or "", "kinds": [k for k in cfg.get("kinds") or DEFAULT_KINDS if k in KINDS],
            "base": cfg.get("base") if isinstance(cfg.get("base"), dict) else {},
            "last_sync": cfg.get("last_sync"), "conflicts": cfg.get("conflicts") or []}


def save_config(base, cfg: dict) -> None:
    _atomic_write(Path(base) / CONFIG, json.dumps(cfg, indent=1, ensure_ascii=False) + "\n")


def configure(base, folder: str, name: str, mode: str = "folder", kinds: list | None = None) -> dict:
    folder = (folder or "").strip()
    if not folder:
        raise ValueError("choose the shared folder")
    p = Path(folder).expanduser()
    if not p.is_dir():
        raise ValueError("the shared folder does not exist")
    if p.resolve() == Path(base).resolve() or Path(base).resolve() in p.resolve().parents:
        raise ValueError("the shared folder can't be inside the Artemis data folder")
    name = " ".join((name or "").split())[:80]
    if not name:
        raise ValueError("enter your name: it goes into the change history")
    if mode not in ("folder", "git"):
        raise ValueError("mode must be folder or git")
    if mode == "git" and not (p / ".git").exists():
        raise ValueError("this folder is not a Git working copy: clone the team repository first, or use folder mode")
    cfg = load_config(base)
    if cfg["folder"] and Path(cfg["folder"]).expanduser().resolve() != p.resolve():
        cfg["base"], cfg["conflicts"], cfg["last_sync"] = {}, [], None  # another folder: start afresh
    cfg.update(folder=str(p), name=name, mode=mode, kinds=[k for k in (kinds or DEFAULT_KINDS) if k in KINDS] or list(DEFAULT_KINDS))
    save_config(base, cfg)
    marker = p / MARKER
    if not marker.exists():
        marker.write_text("This folder is shared by Artemis Threat Hunter (team mode). Each sub-folder holds one kind of "
                          "item; HISTORY.jsonl lists every change. Don't rename the sub-folders.\n", encoding="utf-8")
    return cfg


def _files(folder: Path, suffixes) -> dict:
    out = {}
    if folder.is_dir():
        for f in folder.iterdir():
            if f.is_file() and not f.name.startswith(".") and f.suffix.lower() in suffixes and f.stat().st_size <= MAX_FILE:
                out[f.name] = f
    return out


def _title(path: Path) -> str:
    """A readable name for the history: the item's own name or title when the file has one."""
    try:
        if path.suffix == ".json":
            d = json.loads(path.read_text(encoding="utf-8"))
            return str(d.get("name") or d.get("title") or path.stem)[:120]
        if path.suffix in (".yml", ".yaml"):
            for line in path.read_text(encoding="utf-8").splitlines()[:40]:
                if line.startswith(("title:", "name:")):
                    return line.split(":", 1)[1].strip().strip("'\"")[:120]
    except (OSError, ValueError, AttributeError):
        pass
    return path.stem


def _copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.artemis-tmp")
    shutil.copyfile(src, tmp)
    os.replace(tmp, dst)


def _history(shared: Path, entries: list) -> None:
    if not entries:
        return
    with open(shared / HISTORY, "a", encoding="utf-8", newline="\n") as f:
        for e in entries:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")


def plan(base, cfg: dict | None = None) -> dict:
    """What a sync would do, without changing anything: {"publish", "pull", "conflicts", "same"}."""
    cfg = cfg or load_config(base)
    if not cfg["folder"]:
        raise ValueError("team mode is not set up")
    shared = Path(cfg["folder"])
    if not shared.is_dir():
        raise ValueError(f"the shared folder {shared} can't be reached")
    out = {"publish": [], "pull": [], "conflicts": [], "same": 0}
    for kind in cfg["kinds"]:
        local_dir, label, suffixes = KINDS[kind]
        mine = _files(Path(base) / local_dir, suffixes)
        theirs = _files(shared / kind, suffixes)
        for name in sorted(set(mine) | set(theirs)):
            key = f"{kind}/{name}"
            a = _sha(mine[name]) if name in mine else None
            b = _sha(theirs[name]) if name in theirs else None
            seen = cfg["base"].get(key)
            item = {"kind": kind, "kind_label": label, "file": name,
                    "title": _title(mine.get(name) or theirs.get(name))}
            if a == b:
                out["same"] += 1
            elif b is None:
                out["publish"].append(item)
            elif a is None:
                out["pull"].append(item)
            elif seen == b:
                out["publish"].append(item)
            elif seen == a:
                out["pull"].append(item)
            else:
                out["conflicts"].append(item)
    return out


def sync(base, cfg: dict | None = None, resolve: dict | None = None, git_runner=None) -> dict:
    """Publish and pull (see the module docstring). resolve: {"kind/file": "mine" | "theirs"} for conflicts.
    Returns the plan carried out, the history entries written and, in Git mode, the git steps."""
    cfg = cfg or load_config(base)
    shared = Path(cfg["folder"] or "")
    git_log = []
    if cfg["mode"] == "git":
        git_log.append(_git(shared, ["pull", "--ff-only"], git_runner, allow_fail=True))
    p = plan(base, cfg)
    resolve = resolve or {}
    who, at, hist = cfg["name"], _now(), []
    done = {"published": [], "pulled": [], "conflicts": []}
    for item in p["conflicts"]:
        choice = resolve.get(f"{item['kind']}/{item['file']}")
        if choice == "mine":
            p["publish"].append(item)
        elif choice == "theirs":
            p["pull"].append(item)
        else:
            done["conflicts"].append(item)
    for item in p["publish"]:
        src = Path(base) / KINDS[item["kind"]][0] / item["file"]
        dst = shared / item["kind"] / item["file"]
        action = "updated" if dst.exists() else "added"
        _copy(src, dst)
        cfg["base"][f"{item['kind']}/{item['file']}"] = _sha(dst)
        hist.append({"at": at, "who": who, "action": action, "kind": item["kind"], "file": item["file"],
                     "title": item["title"]})
        done["published"].append(item)
    for item in p["pull"]:
        src = shared / item["kind"] / item["file"]
        dst = Path(base) / KINDS[item["kind"]][0] / item["file"]
        _copy(src, dst)
        cfg["base"][f"{item['kind']}/{item['file']}"] = _sha(dst)
        done["pulled"].append(item)
    # Files the same on both sides are in sync: remember them, so a later one-sided change is not a conflict.
    for kind in cfg["kinds"]:
        local_dir, _, suffixes = KINDS[kind]
        mine = _files(Path(base) / local_dir, suffixes)
        theirs = _files(shared / kind, suffixes)
        for name in set(mine) & set(theirs):
            a = _sha(mine[name])
            if a == _sha(theirs[name]):
                cfg["base"][f"{kind}/{name}"] = a
    _history(shared, hist)
    cfg["last_sync"] = at
    cfg["conflicts"] = [f"{c['kind']}/{c['file']}" for c in done["conflicts"]]
    save_config(base, cfg)
    if cfg["mode"] == "git" and (hist or done["pulled"]):
        git_log.append(_git(shared, ["add", "-A"], git_runner))
        msg = f"Artemis: {who} published {len(done['published'])} item(s)" if done["published"] else f"Artemis: {who} synced"
        git_log.append(_git(shared, ["-c", f"user.name={who}", "-c", "user.email=artemis@localhost",
                                     "commit", "-m", msg], git_runner, allow_fail=True))
    return {**done, "history": hist, "git": git_log, "last_sync": at}


def push(base, git_runner=None) -> dict:
    cfg = load_config(base)
    if cfg["mode"] != "git":
        raise ValueError("push is for Git mode")
    return _git(Path(cfg["folder"]), ["push"], git_runner)


def history(base, limit: int = 300) -> list:
    """The newest changes first, from HISTORY.jsonl in the shared folder."""
    cfg = load_config(base)
    if not cfg["folder"]:
        return []
    try:
        lines = (Path(cfg["folder"]) / HISTORY).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in reversed(lines[-5000:]):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            e["kind_label"] = KINDS.get(e.get("kind"), ("", e.get("kind", ""), ()))[1]
            out.append(e)
        if len(out) >= limit:
            break
    return out


def git_log(base, limit: int = 50, git_runner=None) -> list:
    cfg = load_config(base)
    if cfg["mode"] != "git":
        return []
    res = _git(Path(cfg["folder"]), ["log", f"-{int(limit)}", "--pretty=format:%h%x09%an%x09%aI%x09%s"], git_runner,
               allow_fail=True)
    out = []
    for line in (res.get("output") or "").splitlines():
        parts = line.split("\t", 3)
        if len(parts) == 4:
            out.append({"commit": parts[0], "who": parts[1], "at": parts[2], "message": parts[3]})
    return out


def _git(folder: Path, args: list, runner=None, allow_fail: bool = False) -> dict:
    cmd = ["git", "-C", str(folder)] + args
    try:
        if runner is not None:
            code, output = runner(cmd)
        else:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            code, output = r.returncode, (r.stdout + r.stderr).strip()
    except FileNotFoundError:
        raise ValueError("Git is not installed (or not on PATH): install Git, or use folder mode") from None
    except subprocess.TimeoutExpired:
        code, output = 1, "git timed out after 120 s"
    shown = [a for a in args if a != "-c" and "=" not in a]
    step = {"step": "git " + " ".join(shown[:2]), "ok": code == 0,
            "output": output[-2000:]}
    if code != 0 and not allow_fail:
        raise ValueError(f"git {args[0]} failed: {output[-300:] or code}")
    return step
