"""Native desktop window (pywebview). `webview` is imported lazily so this
module imports cleanly, and the non-GUI logic is testable, without pywebview."""
import copy
import gc
import io
import json
import math
import os
import re
import secrets
import sys
import tempfile
import threading
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from artemis import bulk
from artemis.bundle import (APP_NAME, build_payload, load_taxonomy, override_dir, resolve_mine_techniques,
                            resource_path)
from artemis.compiler import compile_card
from artemis.exporter import render_html
from artemis import ioc as iocmod
from artemis import sigma_check
from artemis import campaigns as campmod
from artemis import sigma_sync
from artemis import yara_sync
from artemis import gaps as gapsmod
from artemis import hypothesis as hypmod
from artemis import packs as packmod
from artemis import cases as casemod
from artemis import actors as actormod
from artemis import gib as gibmod
from artemis import convert as convmod
from artemis import vendor_rules as vrmod
from artemis import ai as aimod
from artemis import intel_digest
from artemis import intel_feeds
from artemis import intel_map
from artemis import intel_store
from artemis import intel_targets
from artemis import intel_text
from artemis import rule_health
from artemis import rule_quality
from artemis.api_more import MoreApi
from artemis.api_malware import MalwareApi
from artemis.api_ops import OpsApi
from artemis import d3fend as d3fendmod
from artemis.catalog import load_groups
from artemis.myhunts import (TECH_ID, _atomic_write, _to_detection, _validate, count_yara, data_dir, delete_hunt_report,
                             delete_yara, export_hunts, get_hunt, import_hunts, save_hunt, save_yara)
from artemis.mysigma import DuplicateError, _atomic_write_bytes, _file_stem as _safe_stem, delete_sigma, export_sigma_entries, get_sigma, \
    save_sigma
from artemis import siem
from artemis.siem import elastic as siem_elastic
from artemis.siem import inventory as siem_inventory
from artemis.siem import live as siem_live
from artemis.siem import profile as siem_profile
from artemis.siem import qradar as siem_qradar
from artemis.siem import splunk as siem_splunk
from artemis.sigma import convert_text, import_sigma_folder
from artemis.sigma_rules import parse_sigma, techniques_from_tags, text_rule_id
from artemis.store import KINDS, NO_CONVERSION
from artemis.versions import load_versions, load_vocabulary
from artemis.yara import map_rule, parse_yara

INSTALL_HINT = "pywebview is not installed. Run: py -m pip install pywebview"


def _first(result):
    """pywebview returns a path, a tuple/list of paths, or None/empty on cancel."""
    if not result:
        return None
    if isinstance(result, (list, tuple)):
        return result[0] if result else None
    return result


def _gui_dialog(window, kind: str, filename: str = ""):
    import webview
    if kind == "folder":
        return window.create_file_dialog(webview.FOLDER_DIALOG)
    if kind == "open":
        return window.create_file_dialog(webview.OPEN_DIALOG)
    if kind == "open_many":
        return window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=True)
    return window.create_file_dialog(webview.SAVE_DIALOG, save_filename=filename)


IMPORT_BUSY = {"error": "an import is running — wait for it to finish"}



class AIEnvOff(ValueError):
    """An AI feature needs the analyst's environment data while the safeguard is off."""

class Api(MoreApi, MalwareApi, OpsApi):
    """Exposed to the page as window.pywebview.api. Public methods only; keep
    helpers underscored (pywebview exposes every public attribute)."""

    def __init__(self, dialog=None, store=None, data_dir=None):
        # dialog(kind: "folder" | "save" | "open", filename="") -> path | sequence | None
        # data_dir: where My hunts live (None = My hunts disabled, as in tests that don't need it)
        self._dialog = dialog
        self._data_dir = Path(data_dir) if data_dir is not None else None
        self._window = None
        self._sigma = None
        self._store = store
        if store is not None:
            _settle_heap()
        self._bulk_state = None  # the current/last bulk import: see bulk_apply / bulk_progress
        self._bulk_lock = threading.Lock()
        self._live = {}  # platform -> siem_live.Connection: in memory for this session only, tokens included
        self._export_plans = {}  # plan id -> the export shown to the analyst, created only on confirmation
        self._live_opener = None  # tests: a fake urlopen for the live connections
        self._gib = None  # Group-IB TI connection: in memory for this session only, API key included
        self._actor_pending = None  # actors pulled or read, shown for review before they are saved
        self._pack = None  # the hunt pack opened for import (its document), until installed or replaced
        self._install_role_guard()  # analyst roles: methods that change something check the role and are audited

    def _bind(self, window):
        self._window = window

    def _import_busy(self):
        """While the bulk worker writes, saves and deletes from the UI are refused (the Import window also stays
        modal): two writers on the same technique file would race. None when nothing is running."""
        st = self._bulk_state
        return dict(IMPORT_BUSY) if st is not None and st.get("running") else None

    def _ask(self, kind, filename=""):
        if self._dialog is not None:
            return _first(self._dialog(kind, filename))
        return _first(_gui_dialog(self._window, kind, filename))

    def _ask_many(self, kind, filename=""):
        """Like _ask, but every chosen path (a list; [] on cancel)."""
        got = self._dialog(kind, filename) if self._dialog is not None else _gui_dialog(self._window, kind, filename)
        if not got:
            return []
        return [str(p) for p in (got if isinstance(got, (list, tuple)) else [got])]

    def save_text(self, name: str, text: str) -> dict:
        try:
            path = self._ask("save", name)
            if path is None:
                return {"cancelled": True}
            # newline="": the text is written byte for byte (no CRLF translation on Windows).
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            return {"path": str(path)}
        except Exception as exc:  # surfaced as a toast by the UI
            return {"error": str(exc)}

    def get_cards(self, target_id: str, technique_id: str) -> "list[dict] | dict":
        try:
            return self._card_store().get_cards(target_id, technique_id)
        except Exception as exc:  # non-list result: the UI shows "Couldn't load queries"
            return {"error": str(exc)}

    def import_sigma(self) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            folder = self._ask("folder")
            if folder is None:
                return {"cancelled": True}
            content = resource_path("content")
            vocab = load_vocabulary(content)[0]
            self._sigma = import_sigma_folder(
                Path(folder), resource_path("content/sigma_taxonomy.yaml"), vocab)
            payload, self._store = self._rebuild()
            return payload
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ My hunts

    def _rebuild(self):
        gc.unfreeze()  # the previous store may go now
        try:
            payload, self._store = build_payload(resource_path("content"), override_dir(),
                                                 sigma=self._sigma, my_dir=self._data_dir)
        finally:
            _settle_heap()
        return payload, self._store

    def _hunts_dir(self) -> Path:
        if self._data_dir is None:
            raise ValueError("My hunts storage is not available")
        return self._data_dir / "my-hunts"

    def _yara_dir(self) -> Path:
        if self._data_dir is None:
            raise ValueError("My YARA storage is not available")
        return self._data_dir / "my-yara"

    def get_yara(self, technique_id: str) -> "list[dict] | dict":
        try:
            if self._store is None:
                self._store = self._rebuild()[1]
            return self._store.yara(technique_id)
        except Exception as exc:  # non-list result: the UI shows "Couldn't load YARA rules"
            return {"error": str(exc)}

    def get_technique_sigma(self, technique_id: str) -> "list[dict] | dict":
        """Sigma rules filed under a technique for its Sigma section (CardStore.sigma): mine, then SigmaHQ,
        then generated; each with text, conversion for every target, mapping and the rest."""
        try:
            if not isinstance(technique_id, str) or not technique_id:
                raise ValueError("technique_id is required")
            return self._lib().sigma(technique_id)
        except Exception as exc:  # non-list result: the UI shows "Couldn't load Sigma rules"
            return {"error": str(exc)}

    def save_yara(self, technique_id: str, text: str) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            res = save_yara(self._yara_dir(), technique_id, text)
            return {"payload": self._rebuild()[0], "saved": res["rules"], "replaced": res["replaced"]}
        except Exception as exc:
            return {"error": str(exc)}

    def delete_yara(self, technique_id: str, rule_name: str) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            if not isinstance(rule_name, str) or not rule_name:
                raise ValueError("rule name is required")
            if not delete_yara(self._yara_dir(), technique_id, rule_name):
                raise ValueError(f"rule {rule_name} not found under {technique_id}")
            return {"payload": self._rebuild()[0]}
        except Exception as exc:
            return {"error": str(exc)}

    def save_hunt(self, hunt: dict) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            save_hunt(self._hunts_dir(), hunt)
            return {"payload": self._rebuild()[0]}
        except Exception as exc:
            return {"error": str(exc)}

    def get_hunt(self, hunt_id: str) -> dict:
        """The stored hunt for the editor, `modified` included (send it back on save)."""
        try:
            if not isinstance(hunt_id, str) or not hunt_id:
                raise ValueError("hunt_id is required")
            hunt = get_hunt(self._hunts_dir(), hunt_id)
            if hunt is None:
                raise ValueError(f"hunt {hunt_id} not found; it may have been deleted")
            return {"hunt": hunt}
        except Exception as exc:
            return {"error": str(exc)}

    def delete_hunt(self, hunt_id: str) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            if not isinstance(hunt_id, str) or not hunt_id:
                raise ValueError("hunt_id is required")
            report = delete_hunt_report(self._hunts_dir(), hunt_id)
            out = {"payload": self._rebuild()[0]}
            if report["unreadable"]:
                out["warnings"] = [f"{name} is unreadable and may still contain this hunt; "
                                   f"fix or remove that file" for name in report["unreadable"]]
            return out
        except Exception as exc:
            return {"error": str(exc)}

    def preview_hunt(self, hunt: dict, target_id: str) -> dict:
        """Compile a hunt for one platform without saving it."""
        try:
            content = resource_path("content")
            # The same targets build_payload uses, overrides beside the exe included, so preview == saved card.
            versions = {v.id: v for v in load_versions(content, override_dir(), profiles=self._profiles())}
            if target_id not in versions:
                raise ValueError(f"unknown target {target_id!r}")
            vocab, kinds = load_vocabulary(content)
            norm, ast = _validate(hunt, vocab, kinds, set(versions))
            norm["hunt_id"] = norm["hunt_id"] or "preview"
            card = compile_card(_to_detection(norm, ast), norm["technique_id"], versions[target_id])
            if card is None:
                return {"query": None, "unavailable_reason": "no query for this platform", "notes": []}
            return {"query": card.query, "unavailable_reason": card.unavailable_reason,
                    "notes": list(card.notes)}
        except Exception as exc:
            return {"error": str(exc)}

    def export_hunts(self) -> dict:
        try:
            path = self._ask("save", "my-hunts.artemis-hunts.yaml")
            if path is None:
                return {"cancelled": True}
            count = export_hunts(self._hunts_dir(), Path(path), yara_dir=self._yara_dir(),
                                 sigma_dir=self._sigma_dir())
            out = {"path": str(path), "count": count}
            if n := count_yara(self._yara_dir()):  # absent when there is none, so the old shape holds
                out["yara_count"] = n
            if n := len(export_sigma_entries(self._sigma_dir())):
                out["sigma_count"] = n
            return out
        except Exception as exc:
            return {"error": str(exc)}

    def import_hunts(self, on_duplicate: str) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            if on_duplicate not in ("keep_both", "replace", "skip"):
                raise ValueError("on_duplicate must be keep_both, replace or skip")
            path = self._ask("open")
            if path is None:
                return {"cancelled": True}
            res = import_hunts(self._hunts_dir(), Path(path), on_duplicate, yara_dir=self._yara_dir(),
                               sigma_dir=self._sigma_dir())
            return {"payload": self._rebuild()[0], "imported": res["imported"],
                    "duplicates": res["duplicates"], "errors": res["errors"],
                    "yara_imported": res["yara_imported"], "yara_duplicates": res["yara_duplicates"],
                    "sigma_imported": res["sigma_imported"], "sigma_duplicates": res["sigma_duplicates"]}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Sigma and the rules library

    def _sigma_dir(self) -> Path:
        if self._data_dir is None:
            raise ValueError("My Sigma storage is not available")
        return self._data_dir / "my-sigma"

    def _catalog_warnings(self, ids: list[str]) -> list[str]:
        try:
            return resolve_mine_techniques(ids, self._lib().catalog_ids)[1]
        except Exception:  # a preview never fails over a warning
            return []

    def _lib(self):
        if self._store is None:
            self._store = self._rebuild()[1]
        return self._store

    def list_rules(self, kind: str, query: str = "", filters: dict | None = None, sort: str = "name",
                   offset: int = 0, limit: int = 100) -> dict:
        """{"total": n, "items": [row]}: one page of the YARA or Sigma library (see CardStore.list_rules)."""
        try:
            return self._lib().list_rules(kind, query, filters, sort, offset, limit)
        except Exception as exc:
            return {"error": str(exc)}

    def get_rule(self, kind: str, rule_id: str) -> dict:
        """{"rule": full rule}. `rule_id` is the library `key` from list_rules ("<source>:<rule id>"; a key
        only changes when two rules of one source share an id and text differs, then "#2" is added). A bare
        rule id also works and resolves mine first, then SigmaHQ / curated, then the rest."""
        try:
            if kind not in KINDS:
                raise ValueError(f"kind must be one of {KINDS}")
            rule = self._lib().get_rule(kind, rule_id)
            if rule is None:
                raise ValueError(f"rule {rule_id} not found")
            return {"rule": rule}
        except Exception as exc:
            return {"error": str(exc)}

    def save_sigma(self, text: str, techniques: list | None, on_duplicate: str = "error",
                   rule_id: str | None = None) -> dict:
        """Store a Sigma rule exactly as given (source mine). `techniques` is the chosen list (None = the
        rule's attack.tNNNN tags). With `rule_id` it edits that stored rule (its technique list is replaced by
        `techniques`, or kept when None). on_duplicate: error | replace | keep_both; a clash under "error"
        returns {"error", "duplicate": storage id} so the UI can offer Replace / Keep both / Cancel.
        Returns {"payload", "saved": storage id, "replaced", "techniques" (as stored), "sigmahq_copy",
        "warnings" (ids not in the ATT&CK catalog and where the rule is filed instead)}."""
        try:
            if busy := self._import_busy():
                return busy
            if on_duplicate not in ("error", "replace", "keep_both"):
                raise ValueError("on_duplicate must be error, replace or keep_both")
            if techniques is not None and not isinstance(techniques, list):
                raise ValueError("techniques must be a list of technique ids")
            if not isinstance(text, str):
                raise ValueError("no Sigma rule text")
            sdir = self._sigma_dir()
            if rule_id is not None:
                if not isinstance(rule_id, str) or not rule_id:
                    raise ValueError("rule_id must be a non-empty string")
                stored = get_sigma(sdir, rule_id)
                if stored is None:
                    raise ValueError(f"rule {rule_id} not found; it may have been deleted")
                techniques = techniques if techniques is not None else stored["techniques"]
                on_duplicate = "replace"
            try:
                res = save_sigma(sdir, text, techniques, rule_id=rule_id, on_duplicate=on_duplicate)
            except DuplicateError as exc:
                rule = parse_sigma(text, "Untitled")[0] or {}
                rid = str(rule["id"]) if rule.get("id") is not None else text_rule_id(text)
                return {"error": str(exc), "duplicate": rid}
            payload, store = self._rebuild()
            own = (parse_sigma(text, "Untitled")[0] or {}).get("id")
            return {"payload": payload, "saved": res["rule_id"], "replaced": res["replaced"],
                    "techniques": res["techniques"],
                    "sigmahq_copy": own is not None and store.get_rule("sigma", f"sigmahq:{own}") is not None,
                    "warnings": resolve_mine_techniques(res["techniques"], store.catalog_ids)[1]}
        except Exception as exc:
            return {"error": str(exc)}

    def delete_sigma(self, rule_id: str) -> dict:
        """Delete a stored rule by its My Sigma storage id (`saved` from save_sigma, or `rule_id` of a mine
        library row), not by library key."""
        try:
            if busy := self._import_busy():
                return busy
            if not isinstance(rule_id, str) or not rule_id:
                raise ValueError("rule_id is required")
            if not delete_sigma(self._sigma_dir(), rule_id):
                raise ValueError(f"rule {rule_id} not found")
            return {"payload": self._rebuild()[0]}
        except Exception as exc:
            return {"error": str(exc)}

    def get_sigma(self, rule_id: str) -> dict:
        """{"rule": {rule_id, text, techniques, author, created, modified}} for the editor, by My Sigma
        storage id (the `rule_id` of a mine library row), not by library key."""
        try:
            if not isinstance(rule_id, str) or not rule_id:
                raise ValueError("rule_id is required")
            got = get_sigma(self._sigma_dir(), rule_id)
            if got is None:
                raise ValueError(f"rule {rule_id} not found; it may have been deleted")
            return {"rule": got}
        except Exception as exc:
            return {"error": str(exc)}

    def preview_sigma(self, text: str, techniques: list | None, target_id: str) -> dict:
        """Convert a Sigma text without saving: {"conversion": {target: {ok, reason}}, "query",
        "unavailable_reason", "errors", "warnings"} for `target_id`. `errors` are the line-numbered parse
        errors (then conversion is {} and query None); `warnings` name technique ids (chosen, or the tags
        when `techniques` is None) that are not in the ATT&CK catalog and where the rule will be filed."""
        try:
            if not isinstance(text, str):
                raise ValueError("no Sigma rule text")
            if techniques is not None and (not isinstance(techniques, list)
                                           or not all(isinstance(t, str) for t in techniques)):
                raise ValueError("techniques must be a list of technique ids")
            content = resource_path("content")
            versions = load_versions(content, override_dir(), profiles=self._profiles())
            if target_id not in {v.id for v in versions}:
                raise ValueError(f"unknown target {target_id!r}")
            rule, errors = parse_sigma(text, "Untitled")
            if rule is None:
                return {"conversion": {}, "query": None, "unavailable_reason": None, "errors": errors,
                        "warnings": []}
            chosen = [t.strip().upper() for t in techniques if t.strip()] if techniques is not None \
                else techniques_from_tags(rule)
            warnings = self._catalog_warnings(chosen)
            vocab = load_vocabulary(content)[0]
            try:
                ids, det = convert_text(text, "preview", load_taxonomy(content), vocab, None, (),
                                        require_tags=False)
            except Exception as exc:
                reason = f"{NO_CONVERSION}: {str(exc) or type(exc).__name__}"
                return {"conversion": {v.id: {"ok": False, "reason": reason} for v in versions},
                        "query": None, "unavailable_reason": reason, "errors": [], "warnings": warnings}
            tid = next((t.strip().upper() for t in techniques or [] if t.strip()), None) or \
                (ids[0] if ids else "T0000")
            conversion, query, reason = {}, None, None
            for v in versions:
                card = compile_card(det, tid, v)
                ok, why = (card.query is not None, card.unavailable_reason) if card is not None else \
                    (False, NO_CONVERSION)
                conversion[v.id] = {"ok": ok, "reason": why}
                if v.id == target_id:
                    query, reason = (card.query if card is not None else None), why
            return {"conversion": conversion, "query": query, "unavailable_reason": reason, "errors": [],
                    "warnings": warnings}
        except Exception as exc:
            return {"error": str(exc)}

    def download_rules(self, kind: str, rule_ids: list) -> dict:
        """Write the chosen library rules through a save dialog: YARA as one .yar (de-duplicated by name,
        imports once, a header listing sources and licences); Sigma as a .zip of <rule id>.yml files plus
        LICENSES.txt. `rule_ids` are library keys from list_rules (a bare rule id also works, mine first).
        Keys that no longer resolve are skipped and listed in "missing"; with none left it is an error.
        Returns {"saved": path[, "missing": [keys]]} | {"cancelled": True} | {"error"}."""
        try:
            if kind not in KINDS:
                raise ValueError(f"kind must be one of {KINDS}")
            if not isinstance(rule_ids, list) or not rule_ids or not all(isinstance(r, str) for r in rule_ids):
                raise ValueError("choose at least one rule")
            store = self._lib()
            rules, seen, missing = [], set(), []
            for rid in rule_ids:
                r = store.get_rule(kind, rid)
                if r is None:  # deleted or changed since the UI listed it: skipped and reported
                    if rid not in missing:
                        missing.append(rid)
                    continue
                if r["key"] not in seen:
                    seen.add(r["key"])
                    rules.append(r)
            if not rules:
                raise ValueError("none of the chosen rules exists any more" if len(missing) > 1
                                 else f"rule {missing[0]} not found")
            if kind == "yara":
                data, name = _yara_file(rules).encode("utf-8"), "artemis-yara-rules.yar"
            else:
                data, name = _sigma_zip(rules), "artemis-sigma-rules.zip"
            path = self._ask("save", name)
            if path is None:
                return {"cancelled": True}
            _atomic_write_bytes(Path(path), data)
            return {"saved": str(path), "missing": missing} if missing else {"saved": str(path)}
        except Exception as exc:
            return {"error": str(exc)}

    def save_yara_multi(self, text: str, techniques: list | None) -> dict:
        """Rules-tab Add YARA: store the text under every chosen technique (Ruling P1: the same text in each
        technique's file). With no technique given, the ATT&CK ids named in the rules' meta/tags are used.
        All or nothing: a failure under one technique restores every file. Returns {"payload", "saved",
        "replaced", "techniques"}."""
        try:
            if busy := self._import_busy():
                return busy
            ydir = self._yara_dir()
            if techniques is not None and not isinstance(techniques, list):
                raise ValueError("techniques must be a list of technique ids")
            chosen: list[str] = []
            for t in techniques or []:
                u = t.strip().upper() if isinstance(t, str) else ""
                if not TECH_ID.fullmatch(u):
                    raise ValueError(f"bad technique id {t!r} (expected like T1059 or T1059.001)")
                if u not in chosen:
                    chosen.append(u)
            if not chosen and isinstance(text, str):
                for r in parse_yara(text, "mine")[0]:
                    map_rule(r, {}, None)
                    chosen += [t for t in r.techniques if t not in chosen]
            if not chosen:
                raise ValueError("pick at least one technique (no ATT&CK id in the rule's meta)")
            before = {}
            for tid in chosen:
                p = ydir / f"{tid}.yar"
                before[tid] = p.read_bytes() if p.exists() else None
            saved, replaced = [], []
            try:
                for tid in chosen:
                    res = save_yara(ydir, tid, text)
                    saved += [n for n in res["rules"] if n not in saved]
                    replaced += [n for n in res["replaced"] if n not in replaced]
            except Exception:
                for tid, old in before.items():
                    p = ydir / f"{tid}.yar"
                    if old is None:
                        if p.exists():
                            p.unlink()
                    elif not p.exists() or p.read_bytes() != old:
                        _atomic_write_bytes(p, old)
                raise
            payload = self._rebuild()[0]
            return {"payload": payload, "saved": saved, "replaced": replaced, "techniques": chosen,
                    "keys": self._mine_yara_keys(saved, chosen)}
        except Exception as exc:
            return {"error": str(exc)}

    def rules_exist(self, kind: str, keys: list) -> dict:
        """{"existing": [keys]}: which of these library keys (or bare rule ids) the current library still has,
        so the Rules view can prune its selection after a rebuild."""
        try:
            if kind not in KINDS:
                raise ValueError(f"kind must be one of {KINDS}")
            if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
                raise ValueError("keys must be a list of text")
            store = self._lib()
            return {"existing": [k for k in keys if store.has_rule(kind, k)]}
        except Exception as exc:
            return {"error": str(exc)}

    def _mine_yara_keys(self, names, techniques) -> dict:
        """{name: library key} of the mine rows just written. Several mine rules may share a name under
        different techniques, so the row whose techniques equal the chosen ones wins, then one that overlaps
        them; a name with no such row is left out (the UI then drops its old key)."""
        out, want = {}, set(techniques)
        store = self._lib()
        for name in names:
            rows = [r for r in store.list_rules("yara", name, {"source": ["mine"]}, "name", 0, 1000)["items"]
                    if r["name"] == name]
            exact = [r for r in rows if set(r["techniques"]) == want]
            near = [r for r in rows if want & set(r["techniques"])]
            hit = (exact or near or [None])[0]
            if hit is not None:
                out[name] = hit["key"]
        return out

    @staticmethod
    def _yara_techniques(techniques, text) -> list[str]:
        if techniques is not None and not isinstance(techniques, list):
            raise ValueError("techniques must be a list of technique ids")
        chosen: list[str] = []
        for t in techniques or []:
            u = t.strip().upper() if isinstance(t, str) else ""
            if not TECH_ID.fullmatch(u):
                raise ValueError(f"bad technique id {t!r} (expected like T1059 or T1059.001)")
            if u not in chosen:
                chosen.append(u)
        return chosen

    def _yara_transaction(self, tids, work):
        """Run work(ydir) on the my-yara files of `tids`; any exception restores every file byte for byte."""
        ydir = self._yara_dir()
        before = {}
        for tid in tids:
            p = ydir / f"{tid}.yar"
            before[tid] = p.read_bytes() if p.exists() else None
        try:
            return work(ydir)
        except Exception:
            for tid, old in before.items():
                p = ydir / f"{tid}.yar"
                if old is None:
                    if p.exists():
                        p.unlink()
                elif not p.exists() or p.read_bytes() != old:
                    _atomic_write_bytes(p, old)
            raise

    def _error_with_payload(self, exc) -> dict:
        out = {"error": str(exc)}
        try:
            out["payload"] = self._rebuild()[0]  # files were restored: the UI refreshes to what is stored
        except Exception:
            pass
        return out

    def replace_yara(self, old_name: str, old_techniques: list, text: str, techniques: list | None) -> dict:
        """Rules-tab Edit YARA: store `text` under `techniques` (None/[] = the ids in the rules' meta) and take
        the old rule `old_name` away from the techniques it no longer has (from all of them when the edit
        renamed it), as one change: any failure (a parse error, a delete refused because another rule uses
        it) restores every file and returns {"error", "payload"}. Returns {"payload", "saved", "replaced",
        "techniques", "removed_from", "clash"} (clash: [{technique, name}] same-named rules already under a
        target technique that the save overwrote)."""
        try:
            if busy := self._import_busy():
                return busy
            if not isinstance(old_name, str) or not old_name:
                raise ValueError("the rule being edited has no name")
            olds = self._yara_techniques(old_techniques, None)
            chosen = self._yara_techniques(techniques, text)
            if not chosen and isinstance(text, str):
                for r in parse_yara(text, "mine")[0]:
                    map_rule(r, {}, None)
                    chosen += [t for t in r.techniques if t not in chosen]
            if not chosen:
                raise ValueError("pick at least one technique (no ATT&CK id in the rule's meta)")

            def work(ydir):
                saved, replaced, removed, clash = [], [], [], []
                for tid in chosen:
                    res = save_yara(ydir, tid, text)
                    # A same-named rule that was already here, other than the one being edited, was overwritten.
                    clash += [{"technique": tid, "name": n} for n in res["replaced"]
                              if not (tid in olds and n == old_name)]
                    saved += [n for n in res["rules"] if n not in saved]
                    replaced += [n for n in res["replaced"] if n not in replaced]
                renamed = old_name not in saved
                for tid in olds:
                    if (renamed or tid not in chosen) and delete_yara(ydir, tid, old_name):
                        removed.append(tid)
                return saved, replaced, removed, clash
            try:
                saved, replaced, removed, clash = self._yara_transaction(list(dict.fromkeys(chosen + olds)), work)
            except Exception as exc:
                return self._error_with_payload(exc)
            payload = self._rebuild()[0]
            return {"payload": payload, "saved": saved, "replaced": replaced, "techniques": chosen,
                    "removed_from": removed, "clash": clash, "keys": self._mine_yara_keys(saved, chosen)}
        except Exception as exc:
            return {"error": str(exc)}

    def delete_yara_everywhere(self, rule_name: str, techniques: list) -> dict:
        """Delete one of my YARA rules from every listed technique as one change: if any technique refuses (another
        rule there uses it), every file is restored and {"error", "payload"} returned. {"payload", "removed"}."""
        try:
            if busy := self._import_busy():
                return busy
            if not isinstance(rule_name, str) or not rule_name:
                raise ValueError("rule name is required")
            tids = self._yara_techniques(techniques, None)

            def work(ydir):
                removed = [t for t in tids if delete_yara(ydir, t, rule_name)]
                if not removed:
                    raise ValueError(f"rule {rule_name} not found")
                return removed
            try:
                removed = self._yara_transaction(tids, work)
            except Exception as exc:
                return self._error_with_payload(exc)
            return {"payload": self._rebuild()[0], "removed": removed}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ bulk import

    def _bulk_ctx(self):
        """What a bulk parse/apply validates against: the catalog and targets exactly as the app shows them now."""
        payload = self._rebuild()[0]
        return bulk.Context.load(resource_path("content"), override=override_dir(), data_dir=self._data_dir,
                                 catalog_ids={t["id"] for t in payload["techniques"]})

    def bulk_parse(self, source: str, arg=None) -> dict:
        """Preview a bulk import; nothing is written. source: csv | xlsx | folder | paste | artemis. `arg` is the
        path (csv, xlsx, folder), the pasted text (paste) or a list of paths (artemis); None opens the right
        dialog. Returns the ParseResult {"items", "ignored": {"columns", "files"}, "error"} (see artemis.bulk),
        {"cancelled": True}, or {"error"}."""
        try:
            if source not in ("csv", "xlsx", "folder", "paste", "artemis"):
                raise ValueError("source must be csv, xlsx, folder, paste or artemis")
            self._hunts_dir()  # storage must exist to check duplicates against it
            if source == "paste":
                if not isinstance(arg, str):
                    raise ValueError("no text to parse")
            elif source == "artemis":
                arg = [str(p) for p in arg] if isinstance(arg, (list, tuple)) else \
                    ([str(arg)] if arg else self._ask_many("open_many"))
                if not arg:
                    return {"cancelled": True}
            else:
                arg = str(arg) if arg else self._ask("folder" if source == "folder" else "open")
                if arg is None:
                    return {"cancelled": True}
            ctx = self._bulk_ctx()
            parse = {"csv": bulk.parse_csv, "xlsx": bulk.parse_xlsx, "folder": bulk.parse_folder,
                     "paste": bulk.parse_paste, "artemis": bulk.parse_artemis_files}[source]
            return parse(arg, ctx=ctx)
        except Exception as exc:
            return {"error": str(exc)}

    def bulk_apply(self, items: list, choices: dict) -> dict:
        """Start writing the previewed items on a worker thread and return at once with {"started": True,
        "total": n}; poll bulk_progress(). `choices`: {item key: "skip" | "replace" | "keep_both"} for duplicates
        (no choice = skip); send the items back as previewed (a "needs_technique" item with `techniques` filled in
        is imported). One import at a time: {"error": "an import is already running"}. Other errors (bad arguments,
        no data folder) are {"error"}."""
        try:
            if not isinstance(items, list) or not isinstance(choices, dict):
                raise ValueError("items must be a list and choices a mapping")
            dirs = {"hunts": self._hunts_dir(), "sigma": self._sigma_dir(), "yara": self._yara_dir()}
            with self._bulk_lock:
                if self._bulk_state is not None and self._bulk_state["running"]:
                    return {"error": "an import is already running"}
                state = {"running": True, "done": 0, "total": len(items), "current": "", "result": None}
                self._bulk_state = state
            try:
                ctx = self._bulk_ctx()
                threading.Thread(target=self._bulk_run, args=(state, items, choices, dirs, ctx),
                                 name="artemis-bulk-apply", daemon=True).start()
            except BaseException:
                state["running"] = False
                raise
            return {"started": True, "total": len(items)}
        except Exception as exc:
            return {"error": str(exc)}

    def _bulk_run(self, state, items, choices, dirs, ctx) -> None:
        def progress(done, total, current):
            state["done"], state["current"] = done, current
        try:
            res = bulk.apply(items, choices, dirs, ctx=ctx, progress=progress)
            try:
                res["payload"] = self._rebuild()[0]
            except Exception as exc:  # the rules are written; only the refresh failed
                res["payload_error"] = str(exc)
            state["result"] = res
        except BaseException as exc:
            state["result"] = {"error": str(exc) or type(exc).__name__}
        finally:
            state["running"] = False

    def bulk_progress(self) -> dict:
        """{"running": bool, "done": n, "total": n, "current": "<title of the last item>", "result": None |
        the apply result {"imported": {hunt, sigma, yara}, "skipped", "rejected", "errors", "outcomes", "processed",
        "total", "stopped", "report", "payload"} | {"error"}}. The result stays until the next bulk_apply."""
        try:
            st = self._bulk_state
            if st is None:
                return {"running": False, "done": 0, "total": 0, "current": "", "result": None}
            running = st["running"]  # read first: result is set before running goes False
            return {"running": running, "done": st["done"], "total": st["total"], "current": st["current"],
                    "result": None if running else st["result"]}
        except Exception as exc:
            return {"running": False, "done": 0, "total": 0, "current": "", "result": {"error": str(exc)}}

    def save_template(self, fmt: str) -> dict:
        """Write artemis-hunts-template.csv / .xlsx (the columns and two example rows) through a save dialog."""
        try:
            if fmt not in ("csv", "xlsx"):
                raise ValueError("fmt must be csv or xlsx")
            path = self._ask("save", f"artemis-hunts-template.{fmt}")
            if path is None:
                return {"cancelled": True}
            bulk.write_template(Path(path), fmt)
            return {"path": str(path)}
        except Exception as exc:
            return {"error": str(exc)}

    def save_setting(self, key: str, value) -> dict:
        """Remember one UI setting in settings.json in the data dir. Only known keys with valid
        values are stored (zoom: a number from 0.8 to 1.5; view: "platform", "sigma" or "yara"; theme: one of
        THEMES); other keys in the file are kept."""
        try:
            if self._data_dir is None:
                raise ValueError("settings storage is not available")
            if key not in SETTING_RULES:
                raise ValueError(f"unknown setting {key!r}")
            if not SETTING_RULES[key](value):
                raise ValueError(f"invalid value for {key}")
            current = _read_json_dict(self._data_dir / SETTINGS_FILE)
            current[key] = value
            save_settings(self._data_dir, current)
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Sigma lint and sample-log test

    def sigma_lint(self, text: str) -> dict:
        """Errors, warnings and hints for a Sigma rule text, each with its line."""
        try:
            return {"issues": sigma_check.lint(text)}
        except Exception as exc:
            return {"error": str(exc)}

    def sigma_test(self, text: str, samples: list | None = None) -> dict:
        """Run a Sigma rule over sample logs: pasted `samples` ([{"name", "text"}]) or files chosen in a dialog
        (Windows event XML, JSON / JSON lines, or .evtx read through wevtutil)."""
        try:
            if samples is None:
                paths = self._ask_many("open_many")
                if not paths:
                    return {"cancelled": True}
                samples = []
                for path in paths:
                    p = Path(path)
                    if p.stat().st_size > 200 * 1024 * 1024:
                        raise ValueError(f"{p.name} is larger than 200 MB")
                    body = sigma_check.evtx_to_xml(str(p)) if p.suffix.lower() == ".evtx" else \
                        p.read_text(encoding="utf-8-sig", errors="replace")
                    samples.append({"name": p.name, "text": body})
            events, names = [], []
            for s in samples:
                if not isinstance(s, dict) or not isinstance(s.get("text"), str):
                    raise ValueError("each sample needs a name and its text")
                name = str(s.get("name") or "pasted events")
                events += sigma_check.load_events(name, s["text"])
                names.append(name)
                if len(events) >= sigma_check.MAX_EVENTS:
                    events = events[:sigma_check.MAX_EVENTS]
                    break
            res = sigma_check.test_rule(text, events)
            res["files"] = names
            return res
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Hunt campaigns

    def _card_store(self):
        """The card store; built on first use, with the data folder (your hunts and Connect SIEM environments)."""
        if self._store is None:
            self._store = build_payload(resource_path("content"), override_dir(), sigma=self._sigma,
                                        my_dir=self._data_dir)[1]
        return self._store

    # ------------------------------------------------------------ Cases: notes, evidence and the hunt report

    def _case(self, fn, *args) -> dict:
        try:
            return {"case": fn(self._need_data(), *args), "tags": casemod.TAG_LABELS}
        except Exception as exc:
            return {"error": str(exc)}

    def case_list(self) -> dict:
        try:
            cases, errors = casemod.list_all(self._data_dir)
            return {"cases": cases, "errors": errors}
        except Exception as exc:
            return {"error": str(exc)}

    def case_get(self, case_id: str) -> dict:
        return self._case(casemod.load, case_id)

    def case_save(self, case: dict) -> dict:
        return self._case(casemod.save, case)

    def case_delete(self, case_id: str) -> dict:
        try:
            casemod.delete(self._need_data(), case_id)
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    def case_note(self, case_id: str, text: str, at: str | None = None) -> dict:
        return self._case(casemod.add_note, case_id, text, at)

    def case_add_hits(self, case_id: str, run: dict) -> dict:
        """Save Run result rows to a case as evidence (each row not reviewed yet)."""
        return self._case(casemod.add_hits, case_id, run)

    def case_add_evidence(self, case_id: str, text: str, note: str = "", tag: str = "unreviewed") -> dict:
        return self._case(casemod.add_evidence, case_id, text, note, tag)

    def case_tag(self, case_id: str, evidence_id: str, tag: str | None = None, note: str | None = None) -> dict:
        return self._case(casemod.tag, case_id, evidence_id, tag, note)

    def case_remove(self, case_id: str, kind: str, entry_id: str) -> dict:
        return self._case(casemod.remove, case_id, kind, entry_id)

    def case_report(self, case_id: str, fmt: str = "md", include_false_positives: bool = True) -> dict:
        """Save the case as a hunt report: Markdown (fmt "md") or PDF (fmt "pdf")."""
        try:
            if fmt not in ("md", "pdf"):
                raise ValueError("fmt must be md or pdf")
            case = casemod.load(self._need_data(), case_id)
            slug = re.sub(r"[^a-z0-9]+", "-", case["name"].lower()).strip("-")[:60] or "case"
            name = f"hunt-report-{slug}.{fmt}"
            if fmt == "md":
                return self.save_text(name, casemod.markdown(case, bool(include_false_positives)))
            data = casemod.pdf(case, bool(include_false_positives))
            path = self._ask("save", name)
            if path is None:
                return {"cancelled": True}
            _atomic_write_bytes(Path(path), data)
            return {"path": str(path)}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Threat actor profiles and Group-IB TI

    def _actor_profiles(self) -> list[dict]:
        content = resource_path("content")
        return actormod.all_profiles(content, self._data_dir, load_groups(content))

    def _technique_names(self) -> dict:
        names = dict(actormod.load_builtin(resource_path("content"))[1])
        try:
            for t in self._card_store().technique_list():
                names[t["id"]] = {"name": t["name"], "tactics": t.get("tactics") or []}
        except Exception:
            pass
        try:  # techniques the card store has no card for keep their ATT&CK name from the Intel feed's refresh
            fresh = intel_store.attack_groups(self._data_dir).get("technique_names") if self._data_dir else None
            for tid, n in (fresh or {}).items():
                if tid not in names and isinstance(n, str):
                    names[tid] = {"name": n, "tactics": []}
        except Exception:
            pass
        return names

    def actors_list(self, target_id: str | None = None) -> dict:
        """Every profile (built-in, ATT&CK catalog, imported) with how many of its techniques are huntable on
        `target_id`, plus the state of the Group-IB connection (never the key)."""
        try:
            cov = set(self._card_store().coverage(target_id)) if target_id else None
            profiles = self._actor_profiles()
            imported = {}
            for p in profiles:
                if p["source"] != "mitre":
                    imported[p["source"]] = imported.get(p["source"], 0) + 1
            return {"actors": [actormod.summary(p, cov) for p in profiles],
                    "builtin_source": actormod.load_builtin(resource_path("content"))[2],
                    "imported": imported, "gib": self._gib_state()}
        except Exception as exc:
            return {"error": str(exc)}

    def actor_get(self, actor_id: str, target_id: str | None = None) -> dict:
        try:
            p = next((x for x in self._actor_profiles() if x["id"] == actor_id), None)
            if p is None:
                raise ValueError("unknown threat actor")
            cov = self._card_store().coverage(target_id) if target_id else {}
            names = self._technique_names()
            techs = []
            for t in p["techniques"]:
                n = names.get(t) or names.get(t.split(".")[0]) or {}
                c = cov.get(t) or {}
                techs.append({"id": t, "name": n.get("name") or t, "tactics": n.get("tactics") or [],
                              "queries": sum(c.values()) if c else 0})
            return {**p, "techniques": techs, "huntable": sum(1 for t in techs if t["queries"])}
        except Exception as exc:
            return {"error": str(exc)}

    def _gib_state(self) -> dict:
        g = self._gib
        return {"connected": g is not None, "url": g.url if g else "", "user": g.username if g else "",
                "default_url": gibmod.DEFAULT_URL}

    def gib_connect(self, username: str, api_key: str, url: str | None = None, verify: bool = True) -> dict:
        """Check the credentials with one read call and keep the connection for this session (memory only)."""
        try:
            conn = gibmod.Connection(username, api_key, url or gibmod.DEFAULT_URL, verify=bool(verify),
                                     opener=getattr(self, "_live_opener", None))
            conn.test()
            self._gib = conn
            return self._gib_state()
        except Exception as exc:
            return {"error": str(exc)}

    def gib_disconnect(self) -> dict:
        self._gib = None
        return self._gib_state()

    def _actor_preview(self, res: dict, source: str) -> dict:
        have = {n.lower() for p in self._actor_profiles() for n in [p["name"]] + p["aliases"]}
        self._actor_pending = {"source": source, "actors": res["actors"]}
        return {"source": source, "threats": res["threats"], "links": res["links"], "errors": res["errors"],
                "actors": [{"id": a["id"], "name": a["name"], "aliases": a["aliases"][:6], "kind": a.get("kind", ""),
                            "origin": a["origin"], "techniques": len(a["techniques"]),
                            "known": any(n.lower() in have for n in [a["name"]] + a["aliases"])}
                           for a in res["actors"]]}

    def gib_pull(self, kinds: list | None = None, with_threats: bool = True) -> dict:
        """Read actors (and the TTPs of their threat reports) from Group-IB TI. Nothing is saved yet."""
        try:
            if self._gib is None:
                return {"error": "connect to Group-IB Threat Intelligence first", "need": "gib"}
            res = self._gib.pull(tuple(kinds or ("apt", "hi")), bool(with_threats))
            if not res["actors"]:
                raise ValueError("Group-IB returned no threat actor (check the licence covers the threat actor feeds)")
            return self._actor_preview(res, "group-ib")
        except Exception as exc:
            return {"error": str(exc)}

    def actors_import_files(self) -> dict:
        """Read actor or threat report JSON saved from Group-IB TI (portal or API). Nothing is saved yet."""
        try:
            paths = self._ask_many("open_many")
            if not paths:
                return {"cancelled": True}
            texts = []
            for p in paths:
                if Path(p).stat().st_size > 100 * 1024 * 1024:
                    raise ValueError(f"{Path(p).name} is larger than 100 MB")
                texts.append(Path(p).read_text(encoding="utf-8", errors="replace"))
            res = gibmod.parse_export(texts)
            if not res["actors"]:
                raise ValueError("no threat actor found in " + ", ".join(Path(p).name for p in paths))
            return self._actor_preview(res, "group-ib")
        except Exception as exc:
            return {"error": str(exc)}

    def actors_install(self, actor_ids: list | None = None) -> dict:
        """Save the reviewed actors (all, or the chosen ids) in the data folder."""
        try:
            pend = self._actor_pending
            if not pend:
                raise ValueError("pull or import actors first")
            want = None if actor_ids is None else set(actor_ids)
            chosen = [a for a in pend["actors"] if want is None or a["id"] in want]
            if not chosen:
                raise ValueError("choose at least one actor")
            n = actormod.save_imported(self._need_data(), pend["source"], chosen)
            self._actor_pending = None
            return {"installed": n, "source": pend["source"]}
        except Exception as exc:
            return {"error": str(exc)}

    def actors_forget(self, source: str) -> dict:
        try:
            actormod.forget(self._need_data(), source)
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Team sharing (hunt packs)

    def pack_contents(self) -> dict:
        """What the data folder can share, per section, for the export picker."""
        try:
            return {"sections": packmod.contents(self._need_data()), "labels": packmod.SECTION_LABELS}
        except Exception as exc:
            return {"error": str(exc)}

    def pack_export(self, meta: dict | None, selection: dict | None, options: dict | None = None) -> dict:
        try:
            opts = options if isinstance(options, dict) else {}
            if selection is not None and not isinstance(selection, dict):
                raise ValueError("selection must be a mapping of section to keys")
            doc, counts = packmod.build(self._need_data(), meta if isinstance(meta, dict) else {}, selection,
                                        keep_addresses=bool(opts.get("keep_addresses")),
                                        keep_progress=bool(opts.get("keep_progress")))
            slug = re.sub(r"[^a-z0-9]+", "-", doc["pack"]["name"].lower()).strip("-")[:60] or "hunt-pack"
            path = self._ask("save", f"{slug}.artemis-pack.yaml")
            if path is None:
                return {"cancelled": True}
            _atomic_write(Path(path), packmod.dump(doc))
            return {"path": str(path), "counts": counts}
        except Exception as exc:
            return {"error": str(exc)}

    def pack_open(self, text: str | None = None) -> dict:
        """Read a pack (from the file dialog, or text) and preview it; pack_install installs from it."""
        try:
            data = self._need_data()
            if text is None:
                path = self._ask("open")
                if path is None:
                    return {"cancelled": True}
                p = Path(path)
                if p.stat().st_size > packmod.MAX_BYTES:
                    raise ValueError("the file is larger than 50 MB")
                text, name = p.read_text(encoding="utf-8"), p.name
            else:
                if not isinstance(text, str):
                    raise ValueError("expected the pack's text")
                name = "pasted pack"
            doc = packmod.parse(text)
            self._pack = doc
            return {"file": name, **packmod.preview(data, doc)}
        except Exception as exc:
            return {"error": str(exc)}

    def pack_install(self, selection: dict | None, on_duplicate: str) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            if self._pack is None:
                raise ValueError("open a hunt pack first")
            if selection is not None and not isinstance(selection, dict):
                raise ValueError("selection must be a mapping of section to keys")
            res = packmod.install(self._need_data(), self._pack, selection, on_duplicate)
            self._pack = None
            return {"payload": self._rebuild()[0], **res}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_list(self) -> dict:
        try:
            items, errors = campmod.list_all(self._data_dir)
            return {"campaigns": items, "errors": errors, "groups": len(load_groups(resource_path("content")))}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_get(self, campaign_id: str) -> dict:
        try:
            camp = campmod.load(self._need_data(), campaign_id)
            camp["progress"] = campmod.progress(camp)
            return {"campaign": camp}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_save(self, campaign: dict) -> dict:
        """Create (no id) or update a campaign: name, actor, reference, description and its technique ids."""
        try:
            camp = campmod.save(self._need_data(), campaign)
            camp["progress"] = campmod.progress(camp)
            return {"campaign": camp}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_delete(self, campaign_id: str) -> dict:
        try:
            campmod.delete(self._need_data(), campaign_id)
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_set_status(self, campaign_id: str, technique_id: str, status: str, note: str | None = None,
                            target_id: str | None = None) -> dict:
        """Record a technique's hunt: status (todo, clean, findings, skipped), a note and the platform used."""
        try:
            camp = campmod.set_status(self._need_data(), campaign_id, technique_id, status, note, target_id)
            camp["progress"] = campmod.progress(camp)
            return {"campaign": camp}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_parse(self, text: str) -> dict:
        """Technique ids named in pasted text (a report, a list), with their names; unknown ids separately."""
        try:
            store = self._card_store()
            ids, unknown = campmod.techniques_in_text(text, store.catalog_ids)
            return {"techniques": [{"id": t, "name": store.names.get(t, t)} for t in ids], "unknown": unknown}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_groups(self) -> dict:
        """ATT&CK groups (id, name, aliases, technique ids) from the bundled catalog, to start a campaign from."""
        try:
            return {"groups": [{"id": p["id"], "name": p["name"], "aliases": p["aliases"], "techniques": p["techniques"]}
                               for p in self._actor_profiles() if p["techniques"]]}
        except Exception as exc:
            return {"error": str(exc)}

    def campaign_report(self, campaign_id: str, target_id: str) -> dict:
        """Save the campaign as a Markdown hunt sheet with every query for `target_id`."""
        try:
            camp = campmod.load(self._need_data(), campaign_id)
            store = self._card_store()
            label = next((v.label for v in self._versions() if v.id == target_id), target_id)
            cards = {t["id"]: store.get_cards(target_id, t["id"]) for t in camp["techniques"]}
            text = campmod.report(camp, store.names, cards, label)
            return self.save_text(re.sub(r"[^A-Za-z0-9_.-]+", "_", camp["name"]).strip("_") + ".md", text)
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Sigma repository sync

    def sync_sources(self) -> dict:
        """SigmaHQ and the repositories synced before, with their last sync time and rule count."""
        try:
            return {"sources": sigma_sync.list_sources(self._data_dir)}
        except Exception as exc:
            return {"error": str(exc)}

    def sync_choose_folder(self) -> dict:
        try:
            path = self._ask("folder")
            return {"cancelled": True} if path is None else {"path": str(path)}
        except Exception as exc:
            return {"error": str(exc)}

    def sync_check(self, source: dict, token: str | None = None) -> dict:
        """Download (or read) the source and compare it with the last sync. Nothing is installed yet. The token,
        for a private repository, is used for this download only: it is not stored or returned."""
        try:
            data = self._need_data()
            if isinstance(source, dict) and source.get("id") == "sigmahq":
                src = dict(sigma_sync.SIGMAHQ)
            else:
                src = sigma_sync.normalize_source(source)
            if src["kind"] == "folder":
                files = sigma_sync.rules_from_folder(src["url"], src["subdir"])
            else:
                url, headers = sigma_sync.archive_request(src, token)
                files = sigma_sync.rules_from_zip(sigma_sync.download(url, headers), src["subdir"])
            current = sigma_sync.index_rules(files)
            if not current:
                raise sigma_sync.SyncError("no Sigma rule found" + (f" under {src['subdir']}/" if src["subdir"] else ""))
            state = sigma_sync.load_state(data, src["id"])
            previous = state.get("rules")
            first = previous is None
            if first and src["id"] == "sigmahq":
                previous = sigma_sync.bundled_sigmahq_state(resource_path("content") / "sigma_bundle.json")
            d = sigma_sync.diff(previous or {}, current)
            self._sync_pending = {"source": src, "rules": current}
            return {"source": src, "diff": d, "total": len(current), "first": first,
                    "synced": state.get("synced")}
        except Exception as exc:
            return {"error": str(exc)}

    def sync_apply(self, source_id: str, remove_deleted: bool = False) -> dict:
        """Install the rules of the last check of `source_id` (see sigma_sync's module doc)."""
        try:
            if busy := self._import_busy():
                return busy
            data = self._need_data()
            pending = getattr(self, "_sync_pending", None)
            if not pending or pending["source"]["id"] != source_id:
                raise ValueError("check the source for updates first")
            src, rules = pending["source"], pending["rules"]
            previous = sigma_sync.load_state(data, src["id"]).get("rules") or {}
            result = {"installed": 0, "skipped": [], "removed": 0}
            recorded = dict(rules)  # what the next check compares against
            if src["id"] == "sigmahq":
                result.update(self._install_sigmahq(data, rules))
            else:
                d = sigma_sync.diff(previous, rules)
                todo = {x["key"] for x in d["new"] + d["changed"]}
                my = data / "my-sigma"
                # What sync itself installed, by hash: a stored rule that matches none of these is the analyst's.
                installed_by_sync = {**sigma_sync.synced_hashes(data, src["id"]),
                                     **{k: (v or {}).get("hash") for k, v in previous.items()}}
                for key, r in rules.items():
                    if key not in todo:
                        continue
                    try:
                        rid = self._sync_rule_id(src, key)
                        have = get_sigma(my, rid)
                        if have is not None:
                            if key not in installed_by_sync:
                                raise ValueError("you already have your own rule with this id; it was not replaced")
                            if sigma_sync.text_hash(have.get("text") or "") != installed_by_sync[key]:
                                raise ValueError("you edited this rule in Artemis; it was not replaced (delete "
                                                 "your copy to take the repository's version)")
                        save_sigma(my, r["text"], None, rule_id=rid, on_duplicate="replace")
                        result["installed"] += 1
                    except Exception as e:
                        result["skipped"].append([r["path"], str(e)])
                        # Not installed: keep its previous state (or none), so the next check offers it again.
                        if key in previous:
                            recorded[key] = previous[key]
                        else:
                            recorded.pop(key, None)
                if remove_deleted:
                    shared = sigma_sync.keys_in_other_repos(data, src["id"])
                    for x in d["removed"]:
                        if x["key"] in shared:
                            result.setdefault("kept", []).append(x["key"])  # another repository still has it
                            continue
                        if delete_sigma(my, self._sync_rule_id(src, x["key"])):
                            result["removed"] += 1
            sigma_sync.save_state(data, src, recorded)
            self._sync_pending = None
            result["payload"] = self._rebuild()[0]
            return result
        except Exception as exc:
            return {"error": str(exc)}

    @staticmethod
    def _sync_rule_id(src: dict, key: str) -> str:
        return f"{src['id']}:{key[5:]}" if key.startswith("path:") else key

    def _install_sigmahq(self, data: Path, rules: dict) -> dict:
        """Write the SigmaHQ rules to <data>/sigma-sync/sigmahq/ and convert them into a bundle that replaces the
        built-in one (the same converter the build uses)."""
        import shutil
        from artemis.catalog import load_catalog
        from artemis.sigma_bundle import build_bundle
        folder = sigma_sync.sync_dir(data) / "sigmahq"
        tmp = sigma_sync.sync_dir(data) / "sigmahq.new"
        if tmp.exists():
            shutil.rmtree(tmp)
        for r in rules.values():
            dest = (tmp / r["path"]).resolve()
            if tmp.resolve() not in dest.parents:
                continue  # never write outside the folder
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(r["text"], encoding="utf-8", newline="")
        content = resource_path("content")
        techniques, source = load_catalog(content, [], [])
        catalog_ids = {t["id"] for t in techniques} if source != "fallback" else None
        bundle = build_bundle([tmp], content / "sigma_taxonomy.yaml", load_vocabulary(content)[0], catalog_ids)
        _atomic_write(sigma_sync.sync_dir(data) / "sigmahq_bundle.json", json.dumps(bundle, ensure_ascii=False))
        if folder.exists():
            shutil.rmtree(folder)
        tmp.rename(folder)
        return {"installed": bundle["rule_count"], "skipped": bundle["skipped"][:200]}

    def sync_forget(self, source_id: str) -> dict:
        """Forget a source. For SigmaHQ this goes back to the rules built into Artemis; rules already stored as
        your own from a repository are kept."""
        try:
            import shutil
            data = self._need_data()
            p = sigma_sync._state_path(data, source_id)
            if p.is_file():
                p.unlink()
            if source_id == "sigmahq":
                for q in (sigma_sync.sync_dir(data) / "sigmahq_bundle.json",):
                    if q.is_file():
                        q.unlink()
                if (sigma_sync.sync_dir(data) / "sigmahq").is_dir():
                    shutil.rmtree(sigma_sync.sync_dir(data) / "sigmahq")
            return {"payload": self._rebuild()[0]}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ YARA Forge sync

    def yara_sync_info(self) -> dict:
        """The installed YARA Forge rules (synced package or built-in) and the packages on offer."""
        try:
            out = yara_sync.info(self._data_dir)
            try:
                b = json.loads((resource_path("content") / "yara_bundle.json").read_text(encoding="utf-8"))
                out["builtin"] = {"rule_count": b.get("rule_count"), "generated": b.get("generated")}
            except Exception:
                out["builtin"] = None
            return out
        except Exception as exc:
            return {"error": str(exc)}

    def yara_sync_check(self, package: str = "core") -> dict:
        """Download the latest YARA Forge package and compare it; nothing is installed yet."""
        try:
            data = self._need_data()
            answer, pending = yara_sync.check(data, package, resource_path("content") / "yara_bundle.json",
                                              opener=getattr(self, "_yara_sync_opener", None))
            self._yara_pending = pending
            return answer
        except Exception as exc:
            return {"error": str(exc)}

    def yara_sync_apply(self) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            data = self._need_data()
            pending = getattr(self, "_yara_pending", None)
            if not pending:
                raise ValueError("check for updates first")
            from artemis.catalog import load_catalog
            content = resource_path("content")
            techniques, source = load_catalog(content, [], [])
            catalog_ids = {t["id"] for t in techniques} if source != "fallback" else None
            result = yara_sync.apply(data, pending, content / "yara_attack_map.yaml", catalog_ids)
            self._yara_pending = None
            result["payload"] = self._rebuild()[0]
            return result
        except Exception as exc:
            return {"error": str(exc)}

    def yara_sync_forget(self) -> dict:
        """Go back to the YARA Forge rules built into Artemis."""
        try:
            yara_sync.forget(self._need_data())
            return {"payload": self._rebuild()[0]}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ IOC hunting

    # ------------------------------------------------------------ Run and export hunts (live connections)

    def _target(self, target_id: str):
        for v in self._versions():
            if v.id == target_id:
                return v
        raise ValueError("unknown platform")

    def live_info(self) -> dict:
        """Which targets can run / export, the connection forms, and the open connections (no secrets)."""
        try:
            targets = {}
            for v in self._versions():
                run = siem_live.run_platform(v.id, v.dialect)
                exp = siem_live.export_platform(v.id, v.dialect)
                targets[v.id] = {"run": run, "export": exp,
                                 "reason": None if run else siem_live.not_runnable_reason(v.dialect)}
            return {"platforms": [{"id": k, **info} for k, info in siem_live.PLATFORMS.items()],
                    "windows": [{"id": k, "label": w[0]} for k, w in siem_live.WINDOWS.items()],
                    "schedules": [{"id": k, "label": s[0]} for k, s in siem_live.SCHEDULES.items()],
                    "severities": list(siem_live.SEVERITIES), "limit": siem_live.LIMIT_DEFAULT,
                    "limit_max": siem_live.LIMIT_MAX, "targets": targets,
                    "connections": {p: c.describe() for p, c in self._live.items()}}
        except Exception as exc:
            return {"error": str(exc)}

    def live_connect(self, platform: str, options: dict) -> dict:
        """Open a connection for this session: checked with one read-only call, kept in memory only. The token is
        never saved or returned."""
        try:
            conn = siem_live.Connection(platform, options or {}, opener=self._live_opener)
            conn.check()
            self._live[platform] = conn
            return {"connection": conn.describe()}
        except Exception as exc:
            return {"error": str(exc)}

    def live_disconnect(self, platform: str) -> dict:
        self._live.pop(platform, None)
        self._export_plans = {k: v for k, v in self._export_plans.items() if v["platform"] != platform}
        return {"ok": True}

    def live_run(self, target_id: str, query: str, window: str = "24h", limit: int = 100) -> dict:
        """Run one hunt query on the connected platform (read-only) and return the rows."""
        try:
            v = self._target(target_id)
            platform = siem_live.run_platform(v.id, v.dialect)
            if platform is None:
                raise ValueError(siem_live.not_runnable_reason(v.dialect))
            conn = self._live.get(platform)
            if conn is None:
                return {"error": f"connect to {siem_live.PLATFORMS[platform]['label']} first", "need": platform}
            return conn.run(query, v.dialect, window, limit)
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Hunt hypothesis builder

    def _hypothesis(self, target_id, technique_ids, actor_id, intel_id=None, malware_id=None):
        actor = None
        if actor_id:
            actor = next((g for g in self._actor_profiles() if g.get("id") == actor_id), None)
            if actor is None:
                raise ValueError("unknown threat group")
        ids = [t.strip().upper() for t in technique_ids or [] if isinstance(t, str) and TECH_ID.fullmatch(t.strip().upper())]
        intel = None
        if intel_id:
            got, intel = self._intel_plan_spec(intel_id, target_id)
            ids = ids or got
        elif malware_id:
            got, intel = self._malware_plan_spec(malware_id, target_id)
            ids = ids or got
        return hypmod.build(ids, self._target(target_id), self._card_store(), actor, intel=intel)

    def hypothesis_build(self, target_id: str, technique_ids: list | None = None, actor_id: str | None = None,
                         intel_id: str | None = None, malware_id: str | None = None) -> dict:
        """A guided hunt plan: hypothesis, data sources and the platform's queries in order. From techniques, a
        threat group, or an Intel feed item (a CVE, a campaign or a news article)."""
        try:
            return self._hypothesis(target_id, technique_ids, actor_id, intel_id, malware_id)
        except Exception as exc:
            return {"error": str(exc)}

    def hypothesis_save(self, target_id: str, technique_ids: list | None = None, actor_id: str | None = None,
                        statement: str | None = None, intel_id: str | None = None, malware_id: str | None = None) -> dict:
        """Save the plan as Markdown (with the analyst's edited hypothesis statement)."""
        try:
            plan = self._hypothesis(target_id, technique_ids, actor_id, intel_id, malware_id)
            if isinstance(statement, str) and statement.strip():
                plan["statement"] = statement.strip()
            slug = re.sub(r"[^a-z0-9]+", "-", plan["title"].lower()).strip("-")[:60] or "hunt-plan"
            return self.save_text(f"hunt-plan-{slug}.md", hypmod.markdown(plan))
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Detection gap analysis

    def gap_live(self, platform: str) -> dict:
        """The detections deployed on a connected platform (read-only)."""
        try:
            conn = self._live.get(platform)
            if conn is None:
                return {"error": f"connect to {siem_live.PLATFORMS.get(platform, {}).get('label', platform)} first",
                        "need": platform}
            dets = conn.list_detections()
            return {"detections": dets, "source": f"{siem_live.PLATFORMS[platform]['label']} ({conn.client.base})"}
        except Exception as exc:
            return {"error": str(exc)}

    def gap_import(self, text: str | None = None) -> dict:
        """Detections from exported files (a file dialog) or from pasted text."""
        try:
            files = []
            if text is not None:
                files.append(("pasted text", text))
            else:
                paths = self._ask_many("open_many")
                if not paths:
                    return {"cancelled": True}
                for p in paths[:200]:
                    p = Path(p)
                    if p.stat().st_size > 50_000_000:
                        raise ValueError(f"{p.name} is larger than 50 MB")
                    files.append((p.name, p.read_text(encoding="utf-8", errors="replace")))
            dets, report = [], []
            for name, body in files:
                try:
                    got = gapsmod.parse_file(name, body)
                    report.append({"name": name, "count": len(got)})
                    dets += got
                except Exception as e:
                    report.append({"name": name, "count": 0, "error": str(e).splitlines()[0][:200]})
            if not dets:
                raise ValueError("no detections found: " + "; ".join(
                    f"{r['name']}: {r.get('error') or 'nothing recognised'}" for r in report))
            return {"detections": dets, "files": report,
                    "source": files[0][0] if len(files) == 1 else f"{len(files)} files"}
        except Exception as exc:
            return {"error": str(exc)}

    def d3fend_open(self, d3_id: str) -> dict:
        """Open a D3FEND countermeasure page in the browser (only ids from the bundled map)."""
        try:
            import webbrowser
            m = d3fendmod.load(resource_path("content"))["countermeasures"].get(str(d3_id))
            if not m or not str(m.get("url", "")).startswith("https://d3fend.mitre.org/"):
                raise ValueError("unknown D3FEND technique")
            if not webbrowser.open(m["url"], new=2):
                raise ValueError("no web browser found")
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    def gap_analyze(self, target_id: str, detections: list, include_disabled: bool = False) -> dict:
        """Deployed detections against the hunt coverage of `target_id`."""
        try:
            store = self._card_store()
            clean = [gapsmod.detection(d.get("name"), [t for t in d.get("techniques") or []
                                                       if isinstance(t, str) and gapsmod.TECH_RE.fullmatch(t)],
                                       d.get("enabled", True), d.get("source", ""), d.get("mapped_by", "tagged"),
                                       d.get("kind", "rule"))
                     for d in (detections or []) if isinstance(d, dict)]
            res = gapsmod.analyze(clean, store.coverage(target_id), store.technique_list(), bool(include_disabled))
            idx = d3fendmod.load(resource_path("content"))
            for r in res["rows"]:   # MITRE D3FEND countermeasures next to each gap
                if r["category"] in ("gap", "blind"):
                    r["d3fend"] = [{k: m[k] for k in ("id", "name", "tactic")}
                                   for m in d3fendmod.for_technique(idx, r["id"], 4)]
            res["d3fend_source"] = idx.get("source", "")
            self._dash_keep_gaps(target_id, res)
            if self._data_dir is not None:  # the Intel feed ranks items your detections already cover lower
                try:
                    intel_store.save_deployed(self._data_dir, {t for d in clean if d.get("enabled", True) or include_disabled
                                                               for t in d.get("techniques") or []}, target_id)
                except Exception:
                    pass
            return res
        except Exception as exc:
            return {"error": str(exc)}

    def gap_report(self, target_id: str, detections: list, include_disabled: bool = False) -> dict:
        try:
            res = self.gap_analyze(target_id, detections, include_disabled)
            if "error" in res:
                return res
            label = self._target(target_id).label
            return self.save_text(f"detection-gaps-{target_id}.md", gapsmod.report(res, label))
        except Exception as exc:
            return {"error": str(exc)}

    def live_export_plan(self, target_id: str, query: str, options: dict) -> dict:
        """Everything that would be created, for the analyst to confirm. Nothing is written here."""
        try:
            v = self._target(target_id)
            platform = siem_live.export_platform(v.id, v.dialect)
            conn = self._live.get(platform) if platform else None
            pattern = conn.pattern if conn is not None and platform == "elastic" else siem_live.DEFAULT_PATTERN
            plan = siem_live.export_plan(v.id, v.dialect, query, options or {}, pattern)
            plan["connected"] = conn is not None
            if platform == "elastic" and conn is not None and conn.kibana is None:
                plan["needs_kibana"] = True
            out = {k: val for k, val in plan.items() if k != "spec"}
            if not plan["manual"]:
                pid = secrets.token_hex(8)
                self._export_plans = {pid: plan}  # only the latest plan shown can be confirmed
                out["plan_id"] = pid
                out["preview"] = siem_live.payload(plan["spec"])
            return out
        except Exception as exc:
            return {"error": str(exc)}

    def live_export_confirm(self, plan_id: str) -> dict:
        """Create exactly the plan the analyst confirmed, on the connected platform."""
        try:
            plan = self._export_plans.pop(plan_id or "", None)
            if plan is None:
                raise ValueError("this export is no longer pending: review it again")
            conn = self._live.get(plan["platform"])
            if conn is None:
                return {"error": f"connect to {siem_live.PLATFORMS[plan['platform']]['label']} first",
                        "need": plan["platform"]}
            return conn.export(plan["spec"])
        except Exception as exc:
            return {"error": str(exc)}

    def _versions(self):
        """Every target the UI shows: bundled, overrides and the saved Connect SIEM environments."""
        return load_versions(resource_path("content"), override_dir(), profiles=self._profiles())

    def ioc_hunt(self, text: str, target_id: str) -> dict:
        """Indicators found in `text` and the hunting queries for them on `target_id`, plus how many of those
        queries every other target can render (for the platform hints)."""
        try:
            if not isinstance(text, str):
                raise ValueError("paste some indicators first")
            if len(text) > 2_000_000:
                raise ValueError("the text is larger than 2 MB: paste fewer indicators")
            versions = self._versions()
            by_id = {v.id: v for v in versions}
            if target_id not in by_id:
                raise ValueError(f"unknown target {target_id!r}")
            iocs = iocmod.parse_iocs(text)
            return {"iocs": iocs.to_dict(), "cards": iocmod.ioc_cards(iocs, by_id[target_id]),
                    "coverage": iocmod.coverage(iocs, versions)}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Convert between vendors and vendor rule libraries

    def _vocab_order(self) -> list[str]:
        import yaml
        data = yaml.safe_load((resource_path("content") / "vocabulary.yaml").read_text(encoding="utf-8"))
        return list(data.get("fields") or [])

    def _vr_dir(self) -> Path:
        if self._data_dir is None:
            raise ValueError("the rule library is not available")
        return self._data_dir

    def convert_info(self) -> dict:
        """Targets that queries can be converted from (every supported target) and the event kinds."""
        try:
            versions = self._versions()
            return {"targets": [{"id": v.id, "label": v.label, "group": v.group,
                                 "readable": bool(v.supported and v.dialect in convmod.DIALECT_PARSERS)}
                                for v in versions],
                    "events": [{"id": k, "label": label} for k, label in convmod.EVENT_LABELS.items()]}
        except Exception as exc:
            return {"error": str(exc)}

    def convert_detect(self, text: str) -> dict:
        """Which platforms `text` reads as, best first."""
        try:
            if not isinstance(text, str) or not text.strip():
                return {"matches": []}
            if len(text) > convmod.MAX_TEXT:
                raise ValueError("the query is longer than 200,000 characters")
            return {"matches": convmod.detect_source(text, self._versions(), self._vocab_order())}
        except Exception as exc:
            return {"error": str(exc)}

    def convert_query(self, text: str, source_id: str, event: str | None = None,
                      dest_ids: list | None = None, title: str | None = None, os_name: str | None = None) -> dict:
        """Read a query written for `source_id` and write it for every other target (or `dest_ids`).
        A query Artemis can't read exactly is refused: {"error", "pos", "line", "column"}."""
        try:
            versions = self._versions()
            by_id = {v.id: v for v in versions}
            if source_id not in by_id:
                raise ValueError(f"unknown platform {source_id!r}")
            if event is not None and event not in convmod.EVENT_LABELS:
                raise ValueError(f"unknown event kind {event!r}")
            try:
                parsed = convmod.parse_query(text, by_id[source_id], event or None, self._vocab_order(),
                                             os_name if os_name in ("linux", "macos") else None)
            except convmod.ParseError as e:
                out = {"error": str(e), "pos": e.pos}
                if e.pos is not None and isinstance(text, str):
                    before = text[:e.pos]
                    out["line"] = before.count("\n") + 1
                    out["column"] = e.pos - (before.rfind("\n") + 1) + 1
                return out
            dests = [v for v in versions if (dest_ids is None or v.id in dest_ids) and v.id != source_id]
            name = (title or "").strip()[:200] or "Converted query"
            return {"source_id": source_id, "event": parsed.event, "os": parsed.os,
                    "event_label": convmod.EVENT_LABELS.get(parsed.event, parsed.event) if parsed.event else None,
                    "detected": parsed.detected, "candidates": parsed.candidates, "notes": parsed.notes,
                    "neutral": convmod.neutral_text(parsed.ast), "conditions": parsed.conditions,
                    "results": [convmod.convert(parsed, v, name) for v in dests]}
        except Exception as exc:
            return {"error": str(exc)}

    def _vr_known(self):
        versions = self._versions()
        return {v.id for v in versions}, set(convmod.EVENT_LABELS), versions

    def vlib_list(self, target_id: str | None = None, query: str = "", include_builtin: bool = True,
                  limit: int = 300) -> dict:
        """The rule library: per-platform counts, and the rules of `target_id` (or of every platform) whose
        title, query, technique or tags contain every word of `query`. Your rules first, then built-in ones."""
        try:
            targets, _, versions = self._vr_known()
            mine = vrmod.list_rules(self._vr_dir()) if self._data_dir is not None else []
            store = self._card_store()
            counts = {}
            for v in versions:
                counts[v.id] = {"mine": sum(1 for r in mine if r["target_id"] == v.id),
                                "builtin": sum(sum(c.values()) for c in store.coverage(v.id).values())
                                if v.supported else 0}
            words = [w for w in (query or "").lower().split() if w]
            limit = max(1, min(int(limit or 300), 2000))

            def hit(text):
                return all(w in text for w in words)

            rows = []
            for r in mine:
                if target_id and r["target_id"] != target_id:
                    continue
                blob = " ".join([r["title"], r.get("description", ""), r["query"], " ".join(r.get("techniques", [])),
                                 " ".join(r.get("tags", []))]).lower()
                if hit(blob):
                    rows.append({**r, "kind": "mine"})
            total_builtin = 0
            if include_builtin and target_id:
                names = store.names
                for c in store.target_cards(target_id):
                    tid = c.get("technique_id") or ""
                    blob = " ".join([c.get("title") or "", c.get("query") or "", tid, names.get(tid, "")]).lower()
                    if not hit(blob):
                        continue
                    total_builtin += 1
                    if len(rows) < limit:
                        rows.append({"id": f"builtin:{tid}:{total_builtin}", "kind": "builtin", "target_id": target_id,
                                     "title": c.get("title"), "description": c.get("description") or "",
                                     "query": c["query"], "event": c.get("event"), "techniques": [tid] if tid else [],
                                     "technique_name": names.get(tid, ""), "source": c.get("source"),
                                     "level": c.get("level"), "notes": c.get("notes") or []})
            return {"counts": counts, "rules": rows[:limit], "truncated": len(rows) > limit,
                    "builtin_matches": total_builtin, "storage": self._data_dir is not None}
        except Exception as exc:
            return {"error": str(exc)}

    def vlib_save(self, rule: dict) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            targets, events, _ = self._vr_known()
            return {"rule": vrmod.save_rule(self._vr_dir(), rule, targets, events)}
        except Exception as exc:
            return {"error": str(exc)}

    def vlib_delete(self, rule_id: str) -> dict:
        try:
            vrmod.delete_rule(self._vr_dir(), rule_id)
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    def vlib_export(self, rule_ids: list | None = None, target_id: str | None = None) -> dict:
        """Save your rules (the ones listed, or every rule of `target_id`, or all) as a rule library file."""
        try:
            rules = vrmod.list_rules(self._vr_dir())
            if rule_ids:
                wanted = set(rule_ids)
                rules = [r for r in rules if r["id"] in wanted]
            elif target_id:
                rules = [r for r in rules if r["target_id"] == target_id]
            if not rules:
                raise ValueError("there are no saved rules to export")
            name = f"artemis-rules-{target_id or 'all'}.json"
            path = self._ask("save", name)
            if path is None:
                return {"cancelled": True}
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(vrmod.export_doc(rules))
            return {"path": str(path), "count": len(rules)}
        except Exception as exc:
            return {"error": str(exc)}

    def vlib_import(self, default_target: str | None = None) -> dict:
        """Import rule library files (.json export) or plain query files (one query each; its platform is
        detected from the text, or `default_target` when it can't be)."""
        try:
            if busy := self._import_busy():
                return busy
            paths = self._ask_many("open_many")
            if not paths:
                return {"cancelled": True}
            targets, events, versions = self._vr_known()
            if default_target and default_target not in targets:
                raise ValueError(f"unknown platform {default_target!r}")
            docs = []
            for p in paths[:200]:
                fp = Path(p)
                if fp.stat().st_size > 20_000_000:
                    docs.append((fp.name, ""))
                    continue
                docs.append((fp.name, fp.read_text(encoding="utf-8-sig", errors="replace")))
            order = self._vocab_order()

            def detect(text):
                m = convmod.detect_source(text, versions, order)
                return m[0]["target_id"] if m and m[0]["rank"] < 2 else None

            res = vrmod.import_rules(self._vr_dir(), docs, targets, events, detect, default_target)
            return {"added": len(res["added"]), "skipped": res["skipped"], "errors": res["errors"],
                    "targets": sorted({r["target_id"] for r in res["added"]})}
        except Exception as exc:
            return {"error": str(exc)}

    def vlib_convert(self, rules: list, dest_id: str, save: bool = True) -> dict:
        """Convert rules ({target_id, query, title, event, id?}) to `dest_id`; with `save`, each converted
        query is saved in dest_id's library (linked to the rule it came from)."""
        try:
            targets, events, versions = self._vr_known()
            by_id = {v.id: v for v in versions}
            if dest_id not in by_id:
                raise ValueError(f"unknown platform {dest_id!r}")
            if not isinstance(rules, list) or not rules:
                raise ValueError("pick at least one rule")
            order = self._vocab_order()
            out, saved = [], 0
            for r in rules[:1000]:
                src = by_id.get(r.get("target_id"))
                title = (r.get("title") or "Converted rule")[:200]
                row = {"id": r.get("id"), "title": title, "source_id": r.get("target_id")}
                if src is None:
                    out.append({**row, "error": "unknown platform"})
                    continue
                try:
                    parsed = convmod.parse_query(r.get("query") or "", src, r.get("event") or None, order)
                except convmod.ParseError as e:
                    out.append({**row, "error": str(e)})
                    continue
                card = convmod.convert(parsed, by_id[dest_id], title)
                row.update(query=card["query"], error=card["unavailable_reason"], notes=card["notes"],
                           event=parsed.event)
                if save and card["query"] and self._data_dir is not None:
                    techs = [t for t in (r.get("techniques") or []) if isinstance(t, str)]
                    rule = vrmod.save_rule(self._vr_dir(), {
                        "target_id": dest_id, "title": title, "description": r.get("description") or "",
                        "query": card["query"], "event": parsed.event, "techniques": techs,
                        "tags": r.get("tags") or [],
                        "converted_from": {"target_id": src.id, "rule_id": str(r.get("id") or ""), "title": title}},
                        targets, events)
                    row["saved_id"] = rule["id"]
                    saved += 1
                out.append(row)
            return {"results": out, "saved": saved, "dest_label": by_id[dest_id].label}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ Connect SIEM

    def _profiles(self):
        return None if self._data_dir is None else self._data_dir / siem.PROFILE_DIR

    def _need_data(self):
        if self._data_dir is None:
            raise ValueError("environment storage is not available")
        return self._data_dir

    def siem_info(self) -> dict:
        """Platforms, their tailorable targets, the offline discovery queries and the saved environments."""
        try:
            content = resource_path("content")
            labels = {v.id: v.label for v in load_versions(content)}
            return {
                "platforms": [{"id": p, "label": info["label"],
                               "targets": [{"id": t, "label": labels.get(t, t)} for t in info["targets"]]}
                              for p, info in siem.PLATFORMS.items()],
                "offline": {
                    "splunk": {"search": siem_splunk.discovery_search(), "scope": siem_splunk.DEFAULT_SCOPE,
                               "window": siem_splunk.DEFAULT_WINDOW},
                    "qradar": {"aql": siem_qradar.discovery_aql(), "scope": siem_qradar.DEFAULT_SCOPE,
                               "window": siem_qradar.DEFAULT_WINDOW,
                               "columns_api": "/api/ariel/databases/events"},
                    "elastic": {"requests": siem_elastic.dev_tools(), "pattern": siem_elastic.DEFAULT_PATTERN,
                                "window": siem_elastic.DEFAULT_WINDOW},
                },
                "profiles": siem_profile.list_profiles(self._data_dir),
            }
        except Exception as exc:
            return {"error": str(exc)}

    def siem_queries(self, platform: str, options: dict | None = None) -> dict:
        """The offline discovery query with the analyst's scope / window / pattern."""
        try:
            o = options or {}
            if platform == "splunk":
                return {"text": siem_splunk.discovery_search(o.get("scope") or "", o.get("code_field") or "EventCode")}
            if platform == "qradar":
                return {"text": siem_qradar.discovery_aql(o.get("code_field") or "Event ID", o.get("scope") or "",
                                                          o.get("window") or "")}
            if platform == "elastic":
                return {"text": "\n\n".join(siem_elastic.dev_tools(o.get("pattern") or "", o.get("window") or ""))}
            raise ValueError(f"unknown platform {platform!r}")
        except Exception as exc:
            return {"error": str(exc)}

    def _siem_result(self, inv, target: str | None) -> dict:
        platform = inv.platform
        target = target or siem.PLATFORMS[platform]["targets"][0]
        mapping = siem_profile.suggest(inv, target, resource_path("content"))
        return {"inventory": inv.to_dict(), "mapping": mapping}

    def siem_discover(self, platform: str, options: dict, target: str | None = None) -> dict:
        """Live, read-only discovery. `options`: url, token, verify (bool), ca_file, and per platform scope /
        window / pattern. The token is used for this call only and is not stored or returned."""
        try:
            if platform not in siem.PLATFORMS:
                raise ValueError(f"unknown platform {platform!r}")
            o = dict(options or {})
            common = {"url": o.get("url") or "", "token": o.pop("token", "") or "",
                      "verify": o.get("verify", True) is not False, "ca_file": o.get("ca_file") or None}
            if platform == "splunk":
                inv = siem_splunk.discover(**common, scope=o.get("scope") or siem_splunk.DEFAULT_SCOPE,
                                           window=o.get("window") or siem_splunk.DEFAULT_WINDOW)
            elif platform == "qradar":
                inv = siem_qradar.discover(**common, scope=o.get("scope") or siem_qradar.DEFAULT_SCOPE,
                                           window=o.get("window") or siem_qradar.DEFAULT_WINDOW)
            else:
                inv = siem_elastic.discover(**common, pattern=o.get("pattern") or siem_elastic.DEFAULT_PATTERN,
                                            window=o.get("window") or siem_elastic.DEFAULT_WINDOW)
            return self._siem_result(inv, target)
        except Exception as exc:
            return {"error": str(exc)}

    def siem_import(self, platform: str, texts: list | None = None, target: str | None = None,
                    options: dict | None = None) -> dict:
        """Offline discovery: the exported results, pasted (`texts`) or chosen in a file dialog (texts None)."""
        try:
            if platform not in siem.PLATFORMS:
                raise ValueError(f"unknown platform {platform!r}")
            if texts is None:
                paths = self._ask_many("open_many")
                if not paths:
                    return {"cancelled": True}
                texts = []
                for path in paths:
                    if Path(path).stat().st_size > 50 * 1024 * 1024:
                        raise ValueError(f"{Path(path).name} is larger than 50 MB")
                    texts.append(Path(path).read_text(encoding="utf-8-sig", errors="replace"))
            texts = [t for t in texts if isinstance(t, str) and t.strip()]
            if not texts:
                raise ValueError("nothing to import")
            parse = {"splunk": siem_splunk.parse_csv, "qradar": siem_qradar.parse_text,
                     "elastic": siem_elastic.parse_text}[platform]
            inv = None
            for t in texts:
                got = parse(t)
                inv = got if inv is None else inv.merge(got)
            o = options or {}
            inv.meta.update({"mode": "import"})
            if platform == "elastic":
                inv.meta["index_pattern"] = (o.get("pattern") or siem_elastic.DEFAULT_PATTERN).replace(" ", "")
            if platform == "qradar" and not inv.meta.get("event_code_field"):
                inv.meta["event_code_field"] = siem_qradar.pick_code_field(inv.fields) or "Event ID"
            if not inv.sources:
                inv.warnings.append("no sources found yet: also import the event count result")
            if not inv.fields:
                inv.warnings.append("no field names found yet: field names are kept as Artemis knows them "
                                    "(unverified) until you import the field list")
            return self._siem_result(inv, target)
        except Exception as exc:
            return {"error": str(exc)}

    def siem_suggest(self, inventory: dict, target: str) -> dict:
        """Re-map a discovery result for another target of the same platform (e.g. Elastic KQL -> ES|QL)."""
        try:
            inv = siem_inventory.Inventory.from_dict(inventory)
            return {"mapping": siem_profile.suggest(inv, target, resource_path("content"))}
        except Exception as exc:
            return {"error": str(exc)}

    def siem_preview(self, name: str, inventory: dict, mapping: dict) -> dict:
        """The target the mapping would save (event filters and template), without saving it."""
        try:
            inv = siem_inventory.Inventory.from_dict(inventory)
            prof = siem_profile.build_profile(name or "Preview", inv, mapping, resource_path("content"))
            return {"query_template": prof["query_template"], "event_filters": prof["event_filters"],
                    "fields": prof["fields"], "label": prof["label"]}
        except Exception as exc:
            return {"error": str(exc)}

    def siem_save(self, name: str, inventory: dict, mapping: dict, profile_id: str | None = None) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            data = self._need_data()
            inv = siem_inventory.Inventory.from_dict(inventory)
            prof = siem_profile.build_profile(name, inv, mapping, resource_path("content"), profile_id or None)
            existing = {p["id"] for p in siem_profile.list_profiles(data)}
            if not profile_id and prof["id"] in existing:
                raise ValueError(f"an environment called {name!r} already exists for this platform; "
                                 "open it from the list to update it, or choose another name")
            siem_profile.save_profile(data, prof)
            return {"payload": self._rebuild()[0], "id": prof["id"]}
        except Exception as exc:
            return {"error": str(exc)}

    def siem_get(self, profile_id: str) -> dict:
        """A saved environment's name, discovery result and mapping, to review or change it again."""
        try:
            prof = siem_profile.load_profile(self._need_data(), profile_id)
            env = prof.get("environment") or {}
            if "inventory" not in env or "mapping" not in env:
                raise ValueError("this environment file has no discovery data; connect again to rebuild it")
            return {"id": prof.get("id"), "name": env.get("name", ""), "inventory": env["inventory"],
                    "mapping": env["mapping"], "url": env.get("url", ""), "built": env.get("built", "")}
        except Exception as exc:
            return {"error": str(exc)}

    def siem_delete(self, profile_id: str) -> dict:
        try:
            if busy := self._import_busy():
                return busy
            siem_profile.delete_profile(self._need_data(), profile_id)
            return {"payload": self._rebuild()[0]}
        except Exception as exc:
            return {"error": str(exc)}

    def siem_choose_ca(self) -> dict:
        try:
            path = self._ask("open")
            return {"cancelled": True} if path is None else {"path": str(path)}
        except Exception as exc:
            return {"error": str(exc)}

    # Only these sites can be opened from the Docs tab, so page content can never launch an arbitrary URL.
    LINK_HOSTS = ("youtu.be", "www.youtube.com", "youtube.com")

    # ------------------------------------------------------------ Intel feed (CVEs, campaigns, news) and News

    INTEL_ENV = {"nvd": "ARTEMIS_NVD_API_KEY", "otx": "ARTEMIS_OTX_API_KEY", "misp_url": "ARTEMIS_MISP_URL",
                 "misp": "ARTEMIS_MISP_KEY", "gib_user": "ARTEMIS_GIB_USER", "gib": "ARTEMIS_GIB_API_KEY"}

    def _intel_map(self):
        return intel_map.load_map(str(resource_path("content")))

    def _intel_keys(self) -> dict:
        """Session keys first, then environment variables. Never written to disk or returned to the page."""
        keys = {k: os.environ.get(env, "") for k, env in self.INTEL_ENV.items()}
        keys.update({k: v for k, v in (getattr(self, "_intel_session", None) or {}).items() if v not in (None, "")})
        return keys

    def _intel_job_state(self) -> dict:
        job = getattr(self, "_intel_job", None)
        if not job:
            return {"running": False}
        return {k: job.get(k) for k in ("running", "done", "total", "label", "started", "finished", "results", "error")}

    def intel_info(self) -> dict:
        """Sources (on/off, last outcome), the RSS feeds, My environment, retention, which keys are set (never
        the keys), and the state of a running refresh."""
        try:
            base = self._need_data()
            m = self._intel_map()
            cfg = intel_store.load_config(base, m)
            st = intel_store.load_state(base)
            keys = self._intel_keys()
            sess = getattr(self, "_intel_session", None) or {}
            key_state = {k: ("session" if sess.get(k) else "environment" if os.environ.get(env) else "")
                         for k, env in self.INTEL_ENV.items()}
            sources = []
            for sid, meta in intel_store.SOURCES.items():
                s = st["sources"].get(sid) or {}
                sources.append({"id": sid, "label": meta["label"], "about": meta["about"], "key": meta["key"],
                                "enabled": cfg["sources"].get(sid, False), "fetched": s.get("fetched", ""),
                                "ok": s.get("ok"), "error": s.get("error", ""), "added": s.get("added", 0),
                                "note": s.get("note", "")})
            feeds = []
            for f in cfg["rss"]:
                s = st["sources"].get("rss:" + f["id"]) or {}
                feeds.append({**f, "fetched": s.get("fetched", ""), "ok": s.get("ok"), "error": s.get("error", ""),
                              "added": s.get("added", 0)})
            return {"sources": sources, "feeds": feeds, "config": {k: cfg[k] for k in (
                        "retention", "refresh_on_start", "first_days", "products", "watch_actors", "misp_url", "gib_url",
                        "sectors", "countries", "regions")},
                    "targets": intel_targets.catalog(resource_path("content")),
                    "keys": key_state, "has_key": {k: bool(v) for k, v in keys.items()},
                    "last_refresh": st.get("last_refresh", ""), "last_visit": st.get("last_visit", ""),
                    "job": self._intel_job_state(), "env": dict(self.INTEL_ENV)}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_settings(self, changes: dict) -> dict:
        try:
            intel_store.save_config(self._need_data(), self._intel_map(), changes)
            self._intel_list_cache = None
            return self.intel_info()
        except Exception as exc:
            return {"error": str(exc)}

    def intel_set_keys(self, keys: dict) -> dict:
        """Keep API keys for this session only (memory). An empty value forgets that key."""
        try:
            if not isinstance(keys, dict):
                raise ValueError("keys must be a mapping")
            sess = dict(getattr(self, "_intel_session", None) or {})
            for k, v in keys.items():
                if k not in self.INTEL_ENV and k != "misp_verify":
                    raise ValueError(f"unknown key {k!r}")
                if k == "misp_verify":
                    sess[k] = bool(v)
                elif v in (None, ""):
                    sess.pop(k, None)
                else:
                    v = str(v).strip()
                    if k == "misp_url" and not v.startswith("https://"):
                        raise ValueError("the MISP address must start with https://")
                    sess[k] = v[:400]
            self._intel_session = sess
            return self.intel_info()
        except Exception as exc:
            return {"error": str(exc)}

    def intel_refresh(self, only: list | None = None) -> dict:
        """Start a refresh of the enabled sources (or `only` these) in the background; poll intel_progress."""
        try:
            base = self._need_data()
            job = getattr(self, "_intel_job", None)
            if job and job.get("running"):
                return {"started": False, "job": self._intel_job_state()}
            profiles = self._actor_profiles()
            keys = self._intel_keys()
            opener = getattr(self, "_live_opener", None)
            job = {"running": True, "done": 0, "total": 0, "label": "", "started": intel_store.now_iso(),
                   "finished": "", "results": None, "error": ""}
            self._intel_job = job

            def progress(done, total, label):
                job.update(done=done, total=total, label=label)

            def work():
                try:
                    r = intel_feeds.Refresh(base, resource_path("content"), keys, opener, progress, profiles)
                    res = r.run(set(only) if only else None)
                    job["results"] = res["results"]
                except Exception as exc:  # pragma: no cover - Refresh catches per source
                    job["error"] = str(exc)
                finally:
                    job["running"] = False
                    job["finished"] = intel_store.now_iso()
                    self._intel_list_cache = None

            t = threading.Thread(target=work, name="artemis-intel-refresh", daemon=True)
            job["thread"] = t
            t.start()
            return {"started": True, "job": self._intel_job_state()}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_progress(self) -> dict:
        return self._intel_job_state()

    def intel_auto(self) -> dict:
        """On start: refresh when it is turned on and the last refresh is more than 20 hours old."""
        try:
            if self._data_dir is None or os.environ.get("ARTEMIS_INTEL_NO_AUTO"):
                return {"started": False}
            base = self._need_data()
            cfg = intel_store.load_config(base, self._intel_map())
            last = intel_store.parse_iso(intel_store.load_state(base).get("last_refresh") or "")
            due = last is None or (datetime.now(timezone.utc) - last).total_seconds() > 20 * 3600
            if not cfg["refresh_on_start"] or not due:
                return {"started": False, "last_refresh": last.isoformat() if last else ""}
            return self.intel_refresh()
        except Exception as exc:
            return {"error": str(exc)}

    def _intel_ctx(self, target_id: str | None) -> dict:
        base = self._need_data()
        cfg = intel_store.load_config(base, self._intel_map())
        store = self._card_store()
        ctx = {"kev": intel_store.kev(base), "epss": intel_store.epss(base)["scores"], "products": cfg["products"],
               "watch": cfg["watch_actors"], "deployed": intel_store.deployed(base),
               "cve_rules": set(self._cve_rules()), "now": datetime.now(timezone.utc),
               "sectors": cfg["sectors"], "countries": cfg["countries"], "regions": cfg["regions"]}
        if cfg["sectors"] or cfg["countries"] or cfg["regions"]:
            content = resource_path("content")
            ctx["target_match"] = lambda it: intel_targets.matches(it, cfg["sectors"], cfg["countries"], cfg["regions"], content)
        if target_id:
            try:
                v = self._target(target_id)
                ctx["huntable"] = set(store.coverage(target_id))
                ctx["platform"] = v.label
            except Exception:
                pass
        return ctx

    def _cve_rules(self) -> dict:
        store = self._card_store()
        hit = getattr(self, "_cve_rule_index", None)
        if hit is None or hit[0] is not store:
            hit = (store, intel_map.sigma_cve_index(getattr(store, "_sigma_list", []) or []))
            self._cve_rule_index = hit
        return hit[1]

    def _intel_all(self) -> list[dict]:
        base = self._need_data()
        out = list(intel_store.cves(base).values())
        cache = self.__dict__.setdefault("_intel_target_cache", {})
        content = str(resource_path("content"))
        for it in intel_store.items(base).values():
            if "sectors" not in it:  # items pulled before industries and countries were read
                key = (it["id"], it.get("updated") or it.get("published") or "")
                if key not in cache:
                    cache[key] = intel_targets.find(content, " ".join([it.get("title") or "", it.get("summary") or ""]))
                it = {**it, "sectors": cache[key][0], "countries": cache[key][1]}
            out.append(it)
        return out

    def _intel_row(self, it, ctx, read, last_visit) -> dict:
        sc, reasons, rel = intel_store.score(it, ctx)
        kv = ctx["kev"].get(it["id"]) if it["kind"] == "cve" else None
        date = it.get("published") or ""
        if kv and kv.get("date_added") and kv["date_added"] + "T00:00:00Z" > date:
            date = kv["date_added"] + "T00:00:00Z"
        e = ctx["epss"].get(it["id"]) if it["kind"] == "cve" else None
        return {"id": it["id"], "kind": it["kind"], "title": it.get("title") or it["id"],
                "source": it.get("source") or ("kev" if kv else "cve"), "source_label": it.get("source_label") or
                ("CVE" if it["kind"] == "cve" else ""), "date": date, "score": sc, "relevant": rel,
                "reason": reasons[0] if reasons else "", "read": it["id"] in read,
                "new": bool(last_visit and date > last_visit), "kev": bool(kv),
                "ransomware": bool(kv and str(kv.get("ransomware", "")).lower() == "known"),
                "epss": e[0] if e else None, "cvss": (it.get("cvss") or {}).get("score"),
                "rule": it["kind"] == "cve" and it["id"] in ctx["cve_rules"],
                "techniques": len(it.get("techniques") or []), "actors": [a["name"] for a in it.get("actors") or []][:3],
                "ioc_count": it.get("ioc_count") or 0, "cves": (it.get("cves") or [])[:5],
                "vendor": it.get("vendor") or (kv or {}).get("vendor") or "",
                "product": it.get("product") or (kv or {}).get("product") or "",
                "sectors": it.get("sectors") or [], "countries": it.get("countries") or [],
                "mine": ctx["target_match"](it) if ctx.get("target_match") else {"sectors": [], "places": []}}

    def intel_list(self, target_id: str | None = None, filters: dict | None = None, offset: int = 0,
                   limit: int = 200) -> dict:
        """The feed, filtered and sorted: kind (all, cve, campaign, news), days, q, relevant, unread, kev,
        source, sort (priority or newest). Counts per kind follow every filter but the kind."""
        try:
            base = self._need_data()
            f = dict(filters or {})
            ctx = self._intel_ctx(target_id)
            read = intel_store.read_map(base)
            st = intel_store.load_state(base)
            last_visit = f.get("since") or st.get("last_visit") or ""
            days = int(f.get("days") or 0)
            cut = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ") if days > 0 else ""
            q = str(f.get("q") or "").strip().lower()
            rows, counts = [], {"all": 0, "cve": 0, "campaign": 0, "news": 0}
            for it in self._intel_all():
                if f.get("source") and it.get("source") != f["source"] and it.get("feed") != f["source"]:
                    continue
                if q and q not in (it["id"] + " " + (it.get("title") or "") + " " + (it.get("summary") or "")[:600] +
                                   " " + (it.get("vendor") or "") + " " + (it.get("product") or "") + " " +
                                   " ".join(a["name"] for a in it.get("actors") or []) + " " +
                                   " ".join(it.get("cves") or [])).lower():
                    continue
                row = self._intel_row(it, ctx, read, last_visit)
                if cut and row["date"] < cut:
                    continue
                if f.get("relevant") and not row["relevant"]:
                    continue
                if f.get("unread") and row["read"]:
                    continue
                if f.get("industry") and not row["mine"]["sectors"]:
                    continue
                if f.get("region") and not row["mine"]["places"]:
                    continue
                if f.get("kev") and not (row["kev"] or any(c in ctx["kev"] for c in it.get("cves") or [])):
                    continue
                counts["all"] += 1
                counts[row["kind"]] = counts.get(row["kind"], 0) + 1
                if f.get("kind") in ("cve", "campaign", "news") and row["kind"] != f["kind"]:
                    continue
                rows.append(row)
            if f.get("sort") == "newest":
                rows.sort(key=lambda r: (r["date"], r["score"]), reverse=True)
            else:
                rows.sort(key=lambda r: (r["score"], r["date"]), reverse=True)
            offset = max(0, int(offset or 0))
            limit = max(1, min(1000, int(limit or 200)))
            return {"items": rows[offset:offset + limit], "total": len(rows), "counts": counts, "offset": offset,
                    "last_refresh": st.get("last_refresh", ""), "last_visit": st.get("last_visit", ""),
                    "new": sum(1 for r in rows if r["new"]), "job": self._intel_job_state(),
                    "mine_set": {"sectors": bool(ctx.get("sectors")),
                                 "places": bool(ctx.get("countries") or ctx.get("regions"))},
                    "empty": not (intel_store.cves(base) or intel_store.items(base))}
        except Exception as exc:
            return {"error": str(exc)}

    def _intel_item(self, item_id: str) -> dict:
        base = self._need_data()
        it = intel_store.cves(base).get(item_id) or intel_store.items(base).get(item_id)
        if it is None:
            raise ValueError("this item is no longer in the feed (it may have been cleared by retention)")
        it = copy.deepcopy(it)
        if it["kind"] != "cve" and "sectors" not in it:
            art = intel_store.load_article(base, item_id) or {}
            text = " ".join([it.get("title") or "", it.get("summary") or "", intel_text.blocks_text(art.get("blocks") or [])])
            it["sectors"], it["countries"] = intel_targets.find(str(resource_path("content")), text)
        return it

    def intel_get(self, item_id: str, target_id: str | None = None) -> dict:
        """One item in full: why it ranks where it does, its techniques (with how each was found and how many
        queries it has on the platform), Sigma rules for its CVEs, IOCs, related items and the article text."""
        try:
            base = self._need_data()
            it = self._intel_item(item_id)
            ctx = self._intel_ctx(target_id)
            sc, reasons, rel = intel_store.score(it, ctx)
            store = self._card_store()
            cov = store.coverage(target_id) if target_id else {}
            names = self._technique_names()
            techs = []
            for t in it.get("techniques") or []:
                n = names.get(t["id"]) or names.get(t["id"].split(".")[0]) or {}
                c = cov.get(t["id"]) or {}
                # A parent technique without its own query is hunted through its sub-techniques that have one.
                kids = [] if c or "." in t["id"] else sorted(x for x in cov if x.startswith(t["id"] + "."))[:3]
                techs.append({**t, "name": n.get("name") or t["id"], "tactics": n.get("tactics") or [],
                              "how_label": intel_map.HOW_LABELS.get(t["how"], t["how"]),
                              "queries": sum(c.values()) if c else 0, "via": kids,
                              "via_queries": sum(sum((cov.get(k) or {}).values()) for k in kids)})
            cves = [it["id"]] if it["kind"] == "cve" else list(it.get("cves") or [])
            idx = self._cve_rules()
            rules = []
            for c in cves:
                for r in idx.get(c) or []:
                    conv = (r.get("conversion") or {}).get(target_id) or {}
                    rules.append({"cve": c, "key": r.get("key"), "rule_id": r.get("rule_id"), "title": r.get("title"),
                                  "level": r.get("level"), "source": r.get("source"),
                                  "techniques": r.get("resolved_techniques") or r.get("techniques") or [],
                                  "converts": bool(conv.get("ok")), "reason": conv.get("reason") or ""})
            kv = ctx["kev"]
            related = []
            if it["kind"] == "cve":
                for o in intel_store.items(base).values():
                    if it["id"] in (o.get("cves") or []):
                        related.append({"id": o["id"], "kind": o["kind"], "title": o.get("title"),
                                        "source_label": o.get("source_label"), "date": o.get("published")})
            else:
                recs = intel_store.cves(base)
                for c in cves[:30]:
                    r = recs.get(c)
                    related.append({"id": c, "kind": "cve", "title": (r or {}).get("title") or (kv.get(c) or {}).get("name") or c,
                                    "in_feed": bool(r), "kev": c in kv, "source_label": "CVE", "date": (r or {}).get("published")})
            iocs = iocmod.parse_iocs(it.get("iocs") or "") if it.get("iocs") else None
            article = intel_store.load_article(base, item_id) if it["kind"] == "news" else None
            e = ctx["epss"].get(it["id"]) if it["kind"] == "cve" else None
            if it["kind"] == "cve" and not it.get("source_label"):
                it = {**it, "source_label": "CISA KEV" if it["id"] in kv else "CVE List"}
            out = {**it, "techniques": techs, "score": sc, "reasons": reasons, "relevant": rel, "rules": rules,
                   "kev": kv.get(it["id"]) if it["kind"] == "cve" else None,
                   "epss": {"score": e[0], "percentile": e[1], "date": intel_store.epss(base)["date"]} if e else None,
                   "related": related[:40], "ioc_counts": {k: len(v) for k, v in iocs.values.items() if v} if iocs else {},
                   "article": article, "read": item_id in intel_store.read_map(base),
                   "platform": ctx.get("platform") or ""}
            cat = intel_targets.load(str(resource_path("content")))
            out["sector_labels"] = [cat["sectors"][x]["label"] for x in it.get("sectors") or [] if x in cat["sectors"]]
            out["country_names"] = [cat["countries"][x]["name"] for x in it.get("countries") or [] if x in cat["countries"]]
            out["huntable"] = sum(1 for t in techs if t["queries"] or t["via_queries"])
            out["can_plan"] = bool(techs or rules or (iocs and iocs.count()))
            if not out["can_plan"]:
                out["plan_note"] = ("No technique, Sigma rule or indicator was found in this item, so there is "
                                    "nothing to hunt for yet. Fetch the full article, or open it and add techniques "
                                    "by hand in the Hunt plan tab.")
            return out
        except Exception as exc:
            return {"error": str(exc)}

    def intel_mark_read(self, ids: list, read: bool = True) -> dict:
        try:
            return {"changed": intel_store.mark_read(self._need_data(), ids, bool(read))}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_visit(self) -> dict:
        try:
            return {"previous": intel_store.visit(self._need_data())}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_article(self, item_id: str, fetch: bool = False) -> dict:
        """The article text kept for a news item; with fetch, read the full page from its address first (for
        feeds that carry only a summary). The text is re-mapped to techniques, actors, CVEs and IOCs."""
        try:
            base = self._need_data()
            it = self._intel_item(item_id)
            if it["kind"] != "news":
                raise ValueError("only news articles have article text")
            if fetch:
                if not str(it.get("url") or "").startswith("https://"):
                    raise ValueError("this article has no https address to read")
                blocks, links, _title = intel_feeds.fetch_article(it["url"], getattr(self, "_live_opener", None))
                if sum(len(b["text"]) for b in blocks) < 200:
                    raise ValueError("the page had no readable article text (it may need a browser or a sign-in). "
                                     "The feed's summary is shown; use View source to read it in your browser.")
                intel_store.save_article(base, item_id, blocks, links, True)
                m = self._intel_map()
                matcher = intel_map.ActorMatcher(self._actor_profiles(), m.get("alias_stoplist"))
                fresh = intel_feeds.enrich({k: v for k, v in it.items() if k not in ("techniques", "actors", "cves", "iocs", "ioc_count")},
                                           m, matcher, intel_text.blocks_text(blocks))
                fresh["text_len"] = sum(len(b["text"]) for b in blocks)
                its = dict(intel_store.items(base))
                its[item_id] = fresh
                intel_store.save_items(base, its)
            return {"article": intel_store.load_article(base, item_id)}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_open_link(self, item_id: str, url: str) -> dict:
        """Open an item's own address, or a link from its article, in the system browser."""
        try:
            import webbrowser
            it = self._intel_item(item_id)
            art = intel_store.load_article(self._need_data(), item_id) or {}
            allowed = {it.get("url")} | set(it.get("refs") or []) | set(art.get("links") or [])
            if not str(url).startswith("https://") or url not in allowed:
                raise ValueError("only this item's own links can be opened")
            if not webbrowser.open(url, new=2):
                raise ValueError("no web browser found")
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_import_files(self) -> dict:
        """Read saved feed files (offline): KEV JSON, EPSS CSV, CVE records or the CVE List zip, NVD answers,
        ATT&CK STIX, RSS or Atom files, OTX or MISP exports, or an Artemis intel pack."""
        try:
            base = self._need_data()
            paths = self._ask_many("open_many")
            if not paths:
                return {"cancelled": True}
            profiles = self._actor_profiles()
            done = []
            for p in paths[:100]:
                p = Path(p)
                try:
                    if p.stat().st_size > 400 * 1024 * 1024:
                        raise ValueError("larger than 400 MB")
                    res = intel_feeds.import_file(base, resource_path("content"), p.name, p.read_bytes(), profiles)
                    done.append({"name": p.name, **res})
                except Exception as e:
                    done.append({"name": p.name, "error": str(e)[:300]})
            self._intel_list_cache = None
            return {"files": done}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_pack_export(self) -> dict:
        """Save the whole feed as one file to carry to an air-gapped Artemis (no keys, nothing you read)."""
        try:
            data = intel_store.pack_export(self._need_data())
            path = self._ask("save", f"artemis-intel-{datetime.now(timezone.utc):%Y-%m-%d}.artemis-intel.gz")
            if path is None:
                return {"cancelled": True}
            _atomic_write_bytes(Path(path), data)
            return {"path": str(path), "bytes": len(data)}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_products_csv(self) -> dict:
        """Product lines read from an asset inventory CSV (not saved: the page adds them to My environment)."""
        try:
            path = self._ask("open")
            if path is None:
                return {"cancelled": True}
            p = Path(path)
            if p.stat().st_size > 20 * 1024 * 1024:
                raise ValueError("the file is larger than 20 MB")
            got = intel_store.products_from_csv(p.read_text(encoding="utf-8-sig", errors="replace"))
            if not got:
                raise ValueError("no product found in " + p.name)
            return {"products": got}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_digest(self, target_id: str, fmt: str = "md", filters: dict | None = None, limit: int = 40) -> dict:
        """Save the top of the feed (by priority, the filters of the Intel tab) as a Markdown or PDF digest."""
        try:
            if fmt not in ("md", "pdf"):
                raise ValueError("fmt must be md or pdf")
            res = self.intel_list(target_id, {**(filters or {}), "sort": "priority"}, 0, max(1, min(200, int(limit))))
            if "error" in res:
                return res
            full = [self.intel_get(r["id"], target_id) for r in res["items"]]
            full = [x for x in full if "error" not in x]
            label = self._target(target_id).label if target_id else ""
            name = f"intel-digest-{datetime.now(timezone.utc):%Y-%m-%d}.{fmt}"
            if fmt == "md":
                return self.save_text(name, intel_digest.markdown(full, label, res["total"]))
            data = intel_digest.pdf(full, label, res["total"])
            path = self._ask("save", name)
            if path is None:
                return {"cancelled": True}
            _atomic_write_bytes(Path(path), data)
            return {"path": str(path)}
        except Exception as exc:
            return {"error": str(exc)}

    def intel_case(self, item_id: str, target_id: str | None = None) -> dict:
        """Open a case for an item: its summary, why it matters and the link, ready for evidence."""
        try:
            it = self.intel_get(item_id, target_id)
            if "error" in it:
                return it
            lines = [it.get("summary") or ""]
            if it.get("reasons"):
                lines.append("Why it matters: " + "; ".join(it["reasons"]))
            if it.get("url"):
                lines.append("Source: " + it["url"])
            case = casemod.save(self._need_data(), {"name": ("Intel: " + (it.get("title") or item_id))[:120],
                                                     "summary": "\n\n".join(x for x in lines if x)[:casemod.MAX_TEXT]})
            return {"case": {"id": case["id"], "name": case["name"]}}
        except Exception as exc:
            return {"error": str(exc)}

    def _intel_plan_spec(self, item_id: str, target_id: str) -> tuple[list[str], dict]:
        it = self.intel_get(item_id, target_id)
        if "error" in it:
            raise ValueError(it["error"])
        version = self._target(target_id)
        store = self._card_store()
        rule_ids = {r["rule_id"] for r in it["rules"] if r.get("rule_id")}
        cards_by_tech = {t: store.get_cards(target_id, t) for t in
                         {tt for r in it["rules"] for tt in r["techniques"]}}
        rule_steps = intel_map.rule_cards(cards_by_tech, rule_ids)
        ioc_cards = iocmod.ioc_cards(iocmod.parse_iocs(it.get("iocs") or ""), version) if it.get("iocs") else []
        ids, how, names = [], {}, {}
        for t in it["techniques"]:
            for x in [t["id"]] + list(t.get("via") or []):
                if x not in ids:
                    ids.append(x)
                    how[x] = t["how_label"] + (f" (sub-technique of {t['id']})" if x != t["id"] else "")
            names[t["id"]] = t["name"]
        since = (it.get("published") or "")[:10]
        if it["kind"] == "cve" and it.get("kev") and it["kev"].get("date_added"):
            since = min(since or it["kev"]["date_added"], it["kev"]["date_added"])
        spec = {"item": {"id": it["id"], "kind": it["kind"], "title": it.get("title"), "url": it.get("url") or "",
                         "source": it.get("source_label") or ""},
                "rule_steps": rule_steps, "ioc_cards": [c for c in ioc_cards if c.get("query")], "how": how,
                "names": names,
                "since": since, "kev": it.get("kev"), "vendor": it.get("vendor") or (it.get("kev") or {}).get("vendor") or "",
                "product": it.get("product") or (it.get("kev") or {}).get("product") or "",
                "actors": [a["name"] for a in it.get("actors") or []], "summary": it.get("summary") or "",
                "cves": [it["id"]] if it["kind"] == "cve" else (it.get("cves") or [])}
        return ids, spec

    def intel_parse(self, text: str) -> dict:
        """Techniques, actors, CVEs and IOCs Artemis finds in pasted text (a report you read elsewhere)."""
        try:
            m = self._intel_map()
            matcher = intel_map.ActorMatcher(self._actor_profiles(), m.get("alias_stoplist"))
            item = intel_feeds.enrich({"title": "", "summary": "", "categories": []}, m, matcher, str(text or "")[:500_000])
            return {"techniques": item["techniques"], "actors": item["actors"], "cves": item["cves"],
                    "ioc_count": item["ioc_count"]}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ AI assistant (optional)

    def _ai_key(self, provider: str) -> str:
        sess = self.__dict__.setdefault("_ai_keys", {})
        return (sess.get(provider) or os.environ.get(aimod.PROVIDERS[provider]["env"], "")).strip()

    def ai_info(self) -> dict:
        """The providers, which have a key (never the key), the chosen provider and models. AI is optional."""
        try:
            cfg = aimod.load_settings(self._data_dir)
            sess = self.__dict__.setdefault("_ai_keys", {})
            providers = []
            for pid, p in aimod.PROVIDERS.items():
                key_state = "session" if sess.get(pid) else "environment" if os.environ.get(p["env"]) else ""
                providers.append({"id": pid, "label": p["label"], "env": p["env"], "key_hint": p["key_hint"],
                                  "key": key_state, "needs_key": pid != "local", "model": cfg["models"][pid]})
            prov = cfg["provider"]
            ready = bool(prov) and bool(cfg["models"].get(prov)) and (prov == "local" or bool(self._ai_key(prov)))
            return {"providers": providers, "provider": prov, "local_url": cfg["local_url"], "ready": ready,
                    "share_environment": cfg["share_environment"],
                    "label": aimod.PROVIDERS[prov]["label"] if prov else "", "model": cfg["models"].get(prov, "")}
        except Exception as exc:
            return {"error": str(exc)}

    def ai_settings(self, changes: dict) -> dict:
        """Save the chosen provider, model names and local server address (never a key)."""
        try:
            aimod.save_settings(self._need_data(), dict(changes or {}))
            return self.ai_info()
        except Exception as exc:
            return {"error": str(exc)}

    def ai_set_key(self, provider: str, key: str) -> dict:
        """Keep a provider's API key in memory for this session only (an empty key forgets it)."""
        try:
            if provider not in aimod.PROVIDERS:
                raise ValueError("unknown AI provider")
            key = str(key or "").strip()
            if any(c in key for c in "\r\n") or len(key) > 400:
                raise ValueError("paste the key on one line")
            sess = self.__dict__.setdefault("_ai_keys", {})
            if key:
                sess[provider] = key
            else:
                sess.pop(provider, None)
            return self.ai_info()
        except Exception as exc:
            return {"error": str(exc)}

    def _assistant(self, provider: str | None = None):
        cfg = aimod.load_settings(self._data_dir)
        prov = provider or cfg["provider"]
        if not prov:
            raise aimod.AIError("AI is optional and turned off: pick a provider in Settings > AI assistant (optional)")
        return aimod.Assistant(prov, cfg["models"].get(prov, ""), self._ai_key(prov), cfg["local_url"],
                               opener=getattr(self, "_ai_opener", None))

    def ai_models(self, provider: str) -> dict:
        """The models the provider offers with this key (checks the key too)."""
        try:
            return {"models": self._assistant(provider).models()[:300]}
        except Exception as exc:
            return {"error": str(exc)}

    def _ai_material(self, target_id: str, source: dict) -> tuple[str, str]:
        """(material sent to the model, short title) for an Intel item, IOCs or pasted text."""
        source = dict(source or {})
        if source.get("intel_id"):
            it = self.intel_get(source["intel_id"], target_id)
            if "error" in it:
                raise ValueError(it["error"])
            lines = [f"{({'cve': 'Vulnerability', 'campaign': 'Campaign', 'news': 'Article'})[it['kind']]}: {it.get('title')}"]
            if it["kind"] == "cve":
                lines.append(f"CVE: {it['id']}")
                if it.get("vendor") or it.get("product"):
                    lines.append(f"Product: {it.get('vendor', '')} {it.get('product', '')}".strip())
                if it.get("cwe"):
                    lines.append("Weakness: " + ", ".join(it["cwe"][:5]))
                if it.get("kev"):
                    lines.append("CISA KEV: exploited in the wild")
            if it.get("source_label"):
                lines.append(f"Source: {it['source_label']}")
            if it.get("summary"):
                lines.append("\nSummary:\n" + it["summary"])
            if it.get("techniques"):
                lines.append("\nATT&CK techniques found by Artemis: " + ", ".join(
                    f"{t['id']} {t.get('name') or ''}".strip() for t in it["techniques"][:20]))
            if it.get("actors"):
                lines.append("Threat actors named: " + ", ".join(a["name"] for a in it["actors"][:6]))
            if it.get("iocs"):
                lines.append("\nIndicators:\n" + "\n".join(str(it["iocs"]).splitlines()[:200]))
            art = it.get("article") or {}
            if art.get("blocks"):
                lines.append("\nArticle text:\n" + intel_text.blocks_text(art["blocks"])[:30_000])
            return "\n".join(lines), str(it.get("title") or it["id"])[:120]
        if source.get("iocs"):
            text = str(source["iocs"])[:60_000]
            note = str(source.get("note") or "").strip()[:2000]
            return ("Indicators of compromise to detect (hashes, IPs, domains, URLs, file names):\n" + text +
                    (f"\n\nContext from the analyst: {note}" if note else "")), "IOCs"
        text = str(source.get("text") or "").strip()
        if not text:
            raise ValueError("nothing to send: pick an item, IOCs or paste a description")
        return text[:60_000], text.splitlines()[0][:120]

    def ai_material(self, target_id: str, source: dict) -> dict:
        """Exactly what a draft would send to the AI provider, to show before sending."""
        try:
            material, title = self._ai_material(target_id, source)
            info = self.ai_info()
            return {"material": material, "title": title, "chars": len(material), "provider": info.get("label", ""),
                    "model": info.get("model", ""), "ready": info.get("ready", False)}
        except Exception as exc:
            return {"error": str(exc)}

    def ai_draft_rule(self, target_id: str, source: dict) -> dict:
        """Ask the AI provider for a Sigma rule from an Intel item, IOCs or a description; Artemis then checks it
        (lint, quality score) and converts it to the platform's query. Nothing is saved."""
        try:
            material, title = self._ai_material(target_id, source)
            label = self._target(target_id).label
            res = self._assistant().complete(aimod.RULE_SYSTEM, aimod.rule_prompt(material, label))
            sigma_text, notes = aimod.extract_sigma(res["text"])
            out = {"sigma": sigma_text, "notes": notes, "provider": res["provider"], "model": res["model"],
                   "title": title}
            try:
                out["quality"] = rule_quality.sigma(sigma_text)
            except ValueError as e:
                out["quality"] = None
                out["quality_error"] = str(e)
            out["lint"] = sigma_check.lint(sigma_text)
            prev = self.preview_sigma(sigma_text, None, target_id)
            out["query"] = prev.get("query")
            out["unavailable_reason"] = prev.get("unavailable_reason") or prev.get("error")
            out["errors"] = prev.get("errors") or []
            return out
        except Exception as exc:
            return {"error": str(exc)}

    def ai_briefing(self, target_id: str, filters: dict | None = None, limit: int = 25) -> dict:
        """A threat briefing written by the AI provider from the top of the Intel feed (the tab's filters)."""
        try:
            res = self.intel_list(target_id, {**(filters or {}), "sort": "priority"}, 0, max(1, min(60, int(limit))))
            if "error" in res:
                return res
            if not res["items"]:
                raise ValueError("no item in the feed matches the filters")
            parts = []
            for i, r in enumerate(res["items"], 1):
                it = self.intel_get(r["id"], target_id)
                if "error" in it:
                    continue
                bits = [f"{i}. [{it['kind']}] {it.get('title')} (priority {it['score']})"]
                if it.get("reasons"):
                    bits.append("   Why: " + "; ".join(it["reasons"][:4]))
                if it.get("summary"):
                    bits.append("   " + re.sub(r"\s+", " ", it["summary"])[:700])
                if it.get("techniques"):
                    bits.append("   Techniques: " + ", ".join(t["id"] for t in it["techniques"][:10]))
                if it.get("url"):
                    bits.append("   Link: " + it["url"])
                parts.append("\n".join(bits))
            cfg = intel_store.load_config(self._need_data(), self._intel_map())
            env = "; ".join(x for x in ("products: " + ", ".join(cfg["products"][:15]) if cfg["products"] else "",
                                        "watched actors: " + ", ".join(cfg["watch_actors"][:10]) if cfg["watch_actors"] else "")
                            if x)
            out = self._assistant().complete(aimod.BRIEF_SYSTEM, aimod.brief_prompt("\n\n".join(parts), env), 8000)
            return {"markdown": out["text"].strip(), "provider": out["provider"], "model": out["model"],
                    "items": len(parts)}
        except Exception as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------ more AI helpers and the environment safeguard

    def _ai_env_on(self) -> bool:
        """The safeguard: may the AI provider see the analyst's environment (SIEM and EDR logs, live hits,
        connections, deployed detections, SIEM profiles)? Off unless the analyst turned it on."""
        return aimod.load_settings(self._data_dir)["share_environment"]

    def _ai_need_env(self, what: str) -> None:
        if not self._ai_env_on():
            raise AIEnvOff(f"{what} sends SIEM or EDR results to your AI provider. Artemis keeps them on this computer "
                           "while 'Let AI see my environment' is off (Settings > AI assistant). Turn it on to use this.")

    def _ai_call(self, system: str, prompt: str, max_tokens: int = 8000, pdf: bytes | None = None) -> dict:
        return self._assistant().complete(system, prompt, max_tokens, pdf)

    @staticmethod
    def _ai_err(exc: Exception) -> dict:
        out = {"error": str(exc)}
        if isinstance(exc, AIEnvOff):
            out["env_off"] = True
        return out

    def ai_explain_query(self, target_id: str, query: str, title: str = "") -> dict:
        """Explain a query in plain language. Only the query text and the platform name are sent."""
        try:
            q = str(query or "").strip()
            if not q:
                raise ValueError("there is no query to explain")
            v = self._target(target_id) if target_id and target_id != "sigma" else None
            lang = f"{v.label} ({v.dialect})" if v else "a Sigma rule"
            prompt = (f"Explain this {lang} query" + (f", titled '{str(title)[:200]}'" if title else "") +
                      ".\n\n<query>\n" + q[:30_000] + "\n</query>")
            res = self._ai_call(aimod.EXPLAIN_SYSTEM, prompt, 4000)
            return {"markdown": res["text"].strip(), "provider": res["provider"], "model": res["model"]}
        except Exception as exc:
            return self._ai_err(exc)

    def ai_hunt_question(self, target_id: str, question: str) -> dict:
        """Turn a question ("did anyone dump LSASS last week?") into ATT&CK techniques and a hypothesis; Artemis
        then builds the hunt plan from the techniques it knows. Only the question is sent."""
        try:
            q = str(question or "").strip()
            if len(q) < 5:
                raise ValueError("ask a question, e.g. 'Is anyone moving laterally with PsExec?'")
            res = self._ai_call(aimod.HUNT_SYSTEM, "<question>\n" + q[:4000] + "\n</question>", 4000)
            data = aimod.extract_json(res["text"])
            names = self._technique_names()
            techs, unknown = [], []
            for t in data.get("techniques") or []:
                tid = str((t or {}).get("id") if isinstance(t, dict) else t).strip().upper()
                if TECH_ID.fullmatch(tid) and tid in names and tid not in [x["id"] for x in techs]:
                    techs.append({"id": tid, "name": names[tid]["name"], "why": str((t or {}).get("why") or "")[:300]
                                  if isinstance(t, dict) else ""})
                elif tid:
                    unknown.append(tid[:20])
            if not techs:
                raise ValueError("the answer named no ATT&CK technique Artemis knows: try asking differently")
            return {"techniques": techs[:12], "unknown": unknown[:10],
                    "hypothesis": str(data.get("hypothesis") or "").strip()[:1500],
                    "notes": str(data.get("notes") or "").strip()[:600],
                    "provider": res["provider"], "model": res["model"]}
        except Exception as exc:
            return self._ai_err(exc)

    def ai_triage(self, target_id: str, run: dict, title: str = "") -> dict:
        """Judge each hit of a live run as likely TP, likely FP or unclear. Needs the environment safeguard on:
        the hits are SIEM or EDR data."""
        try:
            self._ai_need_env("Triage")
            cols = [str(c)[:80] for c in (run or {}).get("columns") or []][:30]
            rows = [r for r in (run or {}).get("rows") or [] if isinstance(r, list)][:60]
            if not cols or not rows:
                raise ValueError("there are no hits to triage")
            v = self._target(target_id)
            lines = [" | ".join(["#"] + cols)]
            for i, r in enumerate(rows, 1):
                lines.append(" | ".join([str(i)] + [re.sub(r"\s+", " ", str(x))[:300] for x in r[:len(cols)]]))
            prompt = (f"Hunt: {str(title or run.get('title') or '')[:200]}\nPlatform: {v.label}\n"
                      f"Query:\n{str(run.get('query') or '')[:4000]}\n\nHits ({len(rows)} rows):\n" + "\n".join(lines))
            res = self._ai_call(aimod.TRIAGE_SYSTEM, prompt, 8000)
            data = aimod.extract_json(res["text"])
            verdicts = {}
            for x in data.get("rows") or []:
                try:
                    n = int(x.get("row"))
                except (TypeError, ValueError, AttributeError):
                    continue
                if 1 <= n <= len(rows) and x.get("verdict") in ("likely_tp", "likely_fp", "unclear"):
                    verdicts[n] = {"row": n, "verdict": x["verdict"], "reason": str(x.get("reason") or "")[:400]}
            return {"summary": str(data.get("summary") or "")[:1500], "rows": [verdicts[k] for k in sorted(verdicts)],
                    "next_steps": [str(s)[:300] for s in (data.get("next_steps") or [])][:8],
                    "sent_rows": len(rows), "provider": res["provider"], "model": res["model"]}
        except Exception as exc:
            return self._ai_err(exc)

    def _ai_case_material(self, case_id: str) -> tuple[str, dict]:
        case = casemod.load(self._need_data(), case_id)
        env = self._ai_env_on()
        lines = [f"Case: {case['name']}", f"Status: {case['status']}"]
        if case.get("analyst"):
            lines.append(f"Analyst: {case['analyst']}")
        if case.get("campaign"):
            lines.append(f"Campaign: {case['campaign']}")
        if case.get("summary"):
            lines.append("Summary so far: " + case["summary"])
        if case.get("queries"):
            lines.append("\nQueries run:")
            for q in case["queries"][:30]:
                lines.append(f"- {q.get('title')} ({q.get('platform_label') or q.get('target_id') or ''}) "
                             f"{q.get('technique_id') or ''}".rstrip())
        lines.append("\nTimeline:")
        for t in case.get("timeline", [])[-150:]:
            txt = str(t.get("text", ""))[:800]
            if t.get("kind") == "evidence" and not env:
                txt = "Evidence added (not shared)"
            lines.append(f"- {t.get('at', '')} [{t.get('kind', '')}] {txt}")
        ev = case.get("evidence", [])
        tags = {}
        for e in ev:
            tags[e.get("tag", "unreviewed")] = tags.get(e.get("tag", "unreviewed"), 0) + 1
        lines.append("\nEvidence: " + (", ".join(f"{n} {k.replace('_', ' ')}" for k, n in tags.items()) or "none"))
        shared = 0
        if ev and env:
            lines.append("Evidence rows:")
            for e in ev[:80]:
                vals = "; ".join(f"{c}={str(v)[:200]}" for c, v in zip(e.get("columns") or [], e.get("values") or []))
                lines.append(f"- [{e.get('tag')}] {vals}" + (f" (note: {e['note'][:300]})" if e.get("note") else ""))
                shared += 1
        elif ev:
            lines.append("(The evidence rows are SIEM or EDR data and were not shared with you.)")
        return "\n".join(lines), {"case": case["name"], "evidence_shared": shared, "evidence_total": len(ev)}

    def ai_case_material(self, case_id: str) -> dict:
        """What a case report draft would send (evidence rows only when the environment safeguard is on)."""
        try:
            text, meta = self._ai_case_material(case_id)
            return {"material": text, "chars": len(text), **meta, **self._ai_who()}
        except Exception as exc:
            return self._ai_err(exc)

    def _ai_who(self) -> dict:
        info = self.ai_info()
        return {"provider": info.get("label", ""), "model": info.get("model", ""), "ready": info.get("ready", False),
                "share_environment": info.get("share_environment", False)}

    def ai_case_report(self, case_id: str) -> dict:
        """Draft the case report (summary, timeline, findings, next steps). Nothing is saved."""
        try:
            text, meta = self._ai_case_material(case_id)
            res = self._ai_call(aimod.CASE_SYSTEM, "<case>\n" + text + "\n</case>", 8000)
            return {"markdown": res["text"].strip(), **meta, "provider": res["provider"], "model": res["model"]}
        except Exception as exc:
            return self._ai_err(exc)

    def ai_read_report(self, target_id: str, source: dict) -> dict:
        """Read a threat report (pasted text, an https link, or a PDF/text file chosen in a dialog) into
        techniques, IOCs and hunt ideas. Artemis keeps only techniques it knows and IOCs it can parse."""
        try:
            source = dict(source or {})
            pdf, text, name = None, "", ""
            if source.get("url"):
                url = str(source["url"]).strip()
                if not url.startswith("https://"):
                    raise ValueError("the link must start with https://")
                blocks, _links, _t = intel_feeds.fetch_article(url, getattr(self, "_live_opener", None))
                text, name = intel_text.blocks_text(blocks), url
                if len(text) < 200:
                    raise ValueError("the page had no readable report text: save it as PDF and open the file")
            elif source.get("text"):
                text, name = str(source["text"]), "pasted text"
            else:
                path = self._ask("open")
                if not path:
                    return {"cancelled": True}
                p = Path(path)
                if p.stat().st_size > aimod.MAX_PDF:
                    raise ValueError("the file is larger than 20 MB")
                data, name = p.read_bytes(), p.name
                if data[:5] == b"%PDF-":
                    pdf = data
                else:
                    text = data.decode("utf-8", errors="replace")
                    if p.suffix.lower() in (".html", ".htm"):
                        text = intel_text.blocks_text(intel_text.article_blocks(text, "https://local.invalid/")[0])
            prompt = "Read this threat report" + (f" ({name})" if name else "") + "."
            if text:
                prompt += "\n\n<report>\n" + text[:100_000] + "\n</report>"
            res = self._ai_call(aimod.REPORT_SYSTEM, prompt, 8000, pdf)
            data = aimod.extract_json(res["text"])
            names = self._technique_names()
            techs = []
            for t in data.get("techniques") or []:
                tid = str((t or {}).get("id") if isinstance(t, dict) else t).strip().upper()
                if TECH_ID.fullmatch(tid) and tid in names and tid not in [x["id"] for x in techs]:
                    techs.append({"id": tid, "name": names[tid]["name"],
                                  "why": str((t or {}).get("why") or "")[:300] if isinstance(t, dict) else ""})
            iocset = iocmod.parse_iocs("\n".join(str(x) for x in (data.get("iocs") or [])[:2000]))
            iocs = [v for vals in iocset.values.values() for v in vals]
            if not pdf and text:  # IOCs the model listed must appear in the report text (no invented indicators)
                low = iocmod.refang(text).lower()
                iocs = [x for x in iocs if x.lower() in low]
            return {"title": str(data.get("title") or name)[:200], "summary": str(data.get("summary") or "")[:2000],
                    "actors": [str(a)[:80] for a in (data.get("actors") or [])][:10], "techniques": techs[:40],
                    "iocs": iocs[:2000], "hunts": [str(h)[:300] for h in (data.get("hunts") or [])][:12],
                    "source": name, "provider": res["provider"], "model": res["model"]}
        except Exception as exc:
            return self._ai_err(exc)

    def ai_fix_query(self, target_id: str, text: str, error: str = "", event: str | None = None) -> dict:
        """Ask for a corrected query (or Sigma rule, target "sigma") that fixes `error`; Artemis checks the fix:
        a Sigma rule is linted and converted, a platform query is read back."""
        try:
            text = str(text or "").strip()
            if not text:
                raise ValueError("there is nothing to fix")
            sigma = not target_id or target_id == "sigma"
            if sigma:
                issues = sigma_check.lint(text)
                err = str(error or "").strip() or "; ".join(f"line {i.get('line')}: {i['message']}" for i in issues
                                                            if i.get("level") == "error")
                what = "Sigma rule"
            else:
                v = self._target(target_id)
                err = str(error or "").strip()
                if not err:
                    try:
                        convmod.parse_query(text, v, event or None, self._vocab_order())
                    except convmod.ParseError as e:
                        err = str(e)
                what = f"{v.label} ({v.dialect}) query"
            if not err:
                raise ValueError("there is no error to fix")
            prompt = (f"This {what} fails with: {err[:2000]}\n\n<query>\n{text[:30_000]}\n</query>")
            res = self._ai_call(aimod.FIX_SYSTEM, prompt, 8000)
            fixed, notes = aimod.extract_code(res["text"])
            out = {"fixed": fixed, "notes": notes, "provider": res["provider"], "model": res["model"]}
            if sigma:
                out["issues"] = sigma_check.lint(fixed)
                out["ok"] = not any(i.get("level") == "error" for i in out["issues"])
            else:
                try:
                    convmod.parse_query(fixed, self._target(target_id), event or None, self._vocab_order())
                    out["ok"], out["still"] = True, ""
                except convmod.ParseError as e:
                    out["ok"], out["still"] = False, str(e)
            return out
        except Exception as exc:
            return self._ai_err(exc)

    def ai_tune(self, target_id: str, query: str, backtest: dict) -> dict:
        """Tuning advice from a backtest's results (hit values: needs the environment safeguard on)."""
        try:
            self._ai_need_env("Tuning from a backtest")
            v = self._target(target_id)
            b = dict(backtest or {})
            lines = [f"Platform: {v.label} ({v.dialect})", "Query:", str(query or "")[:6000],
                     f"\nBacktest: {b.get('count')} hits in {b.get('days', 30)} days ({b.get('summary', '')})"]
            for n in (b.get("noisy") or [])[:8]:
                lines.append(f"- {n.get('column')}: " + ", ".join(f"{x.get('value')} ({x.get('count')})"
                                                                  for x in (n.get("values") or [])[:5]))
            res = self._ai_call(aimod.TUNE_SYSTEM, "\n".join(lines), 6000)
            return {"markdown": res["text"].strip(), "provider": res["provider"], "model": res["model"]}
        except Exception as exc:
            return self._ai_err(exc)

    def _ai_context(self, target_id: str) -> str:
        """What the chat knows: Artemis data always; environment data only with the safeguard on."""
        env = self._ai_env_on()
        v = self._target(target_id)
        store = self._card_store()
        names = self._technique_names()
        cov = store.coverage(v.id)
        tactics = {}
        for t in store.technique_list():
            for ta in t.get("tactics") or ["Other"]:
                tot = tactics.setdefault(ta, [0, 0])
                tot[0] += 1
                tot[1] += 1 if t["id"] in cov else 0
        parts = [f"Platform selected: {v.label}",
                 f"Hunt query coverage on {v.label}: {len(cov)} of {len(store.technique_list())} techniques have queries.",
                 "By tactic (with queries / total): " + "; ".join(f"{k} {b}/{a}" for k, (a, b) in sorted(tactics.items()))]
        missing = [t["id"] + " " + t["name"] for t in store.technique_list() if t["id"] not in cov][:60]
        if missing:
            parts.append("Techniques without queries (first 60): " + ", ".join(missing))
        try:
            cases, _ = casemod.list_all(self._data_dir)
            if cases:
                parts.append("Cases:")
                for c in cases[:30]:
                    parts.append(f"- {c.get('name')} [{c.get('status')}] {str(c.get('summary') or '')[:300]}")
        except Exception:
            pass
        try:
            res = self.intel_list(v.id, {"days": 14, "sort": "priority"}, 0, 20)
            if res.get("items"):
                parts.append("Intel feed, top items of the last 14 days:")
                for r in res["items"]:
                    parts.append(f"- [{r['kind']}] {r['title']} (priority {r['score']}; {r.get('techniques', 0)} techniques)")
        except Exception:
            pass
        if env:
            try:
                dep = sorted(intel_store.deployed(self._data_dir))
                if dep:
                    parts.append("Deployed detections cover: " + ", ".join(dep[:200]))
            except Exception:
                pass
            conns = ", ".join(c.describe()["label"] for c in self._live.values())
            parts.append("Live connections this session: " + (conns or "none"))
            try:
                for c in casemod.list_all(self._data_dir)[0][:10]:
                    full = casemod.load(self._need_data(), c["id"])
                    for e in full.get("evidence", [])[:15]:
                        vals = "; ".join(f"{k}={str(x)[:120]}" for k, x in zip(e.get("columns") or [], e.get("values") or []))
                        parts.append(f"- evidence in {c['name']} [{e.get('tag')}]: {vals}")
            except Exception:
                pass
        else:
            parts.append("Environment data is NOT shared: no SIEM or EDR logs, hits, live connections or deployed "
                         "detections are available to you.")
        return "\n".join(parts)[:80_000]

    def ai_chat(self, target_id: str, messages: list) -> dict:
        """One chat answer about anything in Artemis: the user guide, coverage, cases and the Intel feed, plus the
        environment only when it is shared (the conversation is kept by the page)."""
        try:
            msgs = [m for m in (messages or []) if isinstance(m, dict)][-20:]
            if not msgs or msgs[-1].get("role") != "user":
                raise ValueError("ask a question")
            ctx = self._ai_context(target_id)
            first = {"role": "user", "content": "<context>\n" + ctx + "\n</context>"}
            from artemis.exporter import UI_DIR
            guide = aimod.artemis_guide(UI_DIR / "docs.html")
            system = aimod.CHAT_SYSTEM + ("\n\n<artemis_guide>\n" + guide + "\n</artemis_guide>" if guide else "")
            res = self._assistant().chat(system, [first, {"role": "assistant", "content": "Understood."}] +
                                         [{"role": m.get("role"), "content": str(m.get("content") or "")[:8000]}
                                          for m in msgs], 4000)
            return {"text": res["text"].strip(), "provider": res["provider"], "model": res["model"],
                    "share_environment": self._ai_env_on()}
        except Exception as exc:
            return self._ai_err(exc)

    # ------------------------------------------------------------ rule quality, backtest, rule health

    def rule_quality(self, text: str, target_id: str | None = None, event: str | None = None) -> dict:
        """Score a rule from fixed checks: a Sigma rule (no target) or a query for `target_id`."""
        try:
            if not isinstance(text, str) or not text.strip():
                raise ValueError("there is no rule to score")
            if not target_id or target_id == "sigma":
                return rule_quality.sigma(text)
            v = self._target(target_id)
            try:
                parsed = convmod.parse_query(text, v, event or None, self._vocab_order())
            except convmod.ParseError as e:
                return {"error": f"Artemis can't read this query to score it: {e}"}
            return rule_quality.query(parsed, text)
        except Exception as exc:
            return {"error": str(exc)}

    def backtest(self, target_id: str, query: str, days: int = 30) -> dict:
        """Run a rule read-only over the last 30 (or 7) days on the connected platform and summarise the hits:
        how many, per day, the noisiest values, and exclusions to review."""
        try:
            window = "30d" if int(days) >= 30 else "7d"
            run = self.live_run(target_id, query, window, siem_live.LIMIT_MAX)
            if "error" in run:
                return run
            v = self._target(target_id)
            return rule_health.backtest(run, v.dialect, 30 if window == "30d" else 7)
        except Exception as exc:
            return {"error": str(exc)}

    def rule_health_live(self, platform: str, days: int = 30) -> dict:
        """How the detections deployed on a connected platform fired (read-only)."""
        try:
            conn = self._live.get(platform)
            if conn is None:
                return {"error": f"connect to {siem_live.PLATFORMS.get(platform, {}).get('label', platform)} first",
                        "need": platform}
            res = conn.alert_stats(int(days))
            res["source"] = f"{res['source']} ({conn.client.base})"
            res["days"] = int(days)
            return res
        except Exception as exc:
            return {"error": str(exc)}

    def rule_health_import(self, days: int = 30, text: str | None = None) -> dict:
        """Rule health from an exported alert list (CSV): a file dialog, or pasted text."""
        try:
            name = "pasted text"
            if text is None:
                path = self._ask("open")
                if not path:
                    return {"cancelled": True}
                p = Path(path)
                if p.stat().st_size > 100_000_000:
                    raise ValueError("the file is larger than 100 MB")
                text, name = p.read_text(encoding="utf-8-sig", errors="replace"), p.name
            return {"rules": rule_health.from_csv(text, int(days)), "source": name, "days": int(days)}
        except Exception as exc:
            return {"error": str(exc)}

    def open_link(self, url: str) -> dict:
        """Open a documentation link (the video walkthrough) in the system browser."""
        try:
            import urllib.parse
            import webbrowser
            parts = urllib.parse.urlsplit(str(url))
            if parts.scheme != "https" or parts.hostname not in self.LINK_HOSTS or parts.username or parts.port:
                raise ValueError("only YouTube links can be opened from the docs")
            if not webbrowser.open(parts.geturl(), new=2):
                raise ValueError("no web browser found")
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    def open_data_folder(self) -> dict:
        try:
            if self._data_dir is None:
                raise ValueError("My hunts storage is not available")
            if sys.platform != "win32":
                return {"error": "only supported on Windows"}
            os.startfile(str(self._data_dir))
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}


def _settle_heap() -> None:
    """Collect once, then move what survives (the long-lived rule store) out of the GC's view: a full
    collection over a 5,000-rule library took 120-280 ms and could land inside a Rules-view keystroke."""
    gc.collect()
    gc.freeze()


def _one_line(v) -> str:
    return re.sub(r"[\r\n]+", " ", str(v)).strip() if v not in (None, "") else ""


def _yara_credit(r: dict) -> str:
    parts = [f"source {r['source']}", f"licence {_one_line(r.get('license')) or 'not stated'}"]
    if r.get("author"):
        parts.append(f"author {_one_line(r['author'])}")
    if r.get("reference"):
        parts.append(_one_line(r["reference"]))
    return ", ".join(parts)


def _yara_file(rules: list[dict]) -> str:
    """One .yar: rules de-duplicated by name (helper rules they depend on first), imports hoisted once, a
    header comment. A rule whose name, or whose helper's name, is already taken by different text is left
    out and listed (a YARA ruleset needs unique names; reusing the other text would change its meaning)."""
    imports: list[str] = []
    blocks: dict[str, str] = {}
    selected: list[dict] = []
    helpers: list[str] = []
    left_out: list[tuple[str, str]] = []
    for r in rules:
        own = r.get("own_text") or r["text"]
        deps = list(zip(r.get("depends_on") or [], r.get("deps_text") or []))
        if r["name"] in blocks and blocks[r["name"]] != own:
            left_out.append((r["name"], f"another rule named {r['name']} is included"))
            continue
        clash = next((d for d, t in deps if d in blocks and blocks[d] != t), None)
        if clash is not None:
            left_out.append((r["name"], f"it depends on its own rule {clash}, and a different rule {clash} "
                                        f"is included"))
            continue
        imports += [m for m in r.get("imports") or [] if m not in imports]
        for d, t in deps:
            if d not in blocks:
                blocks[d] = t
                helpers.append(d)
        if r["name"] in blocks:  # already here as another rule's helper (same text): now selected too
            if r["name"] in helpers:
                helpers.remove(r["name"])
            if any(s["name"] == r["name"] for s in selected):
                continue
        blocks[r["name"]] = own
        selected.append(r)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    count = f"{len(selected)} YARA rule(s)" + (f" and {len(helpers)} helper rule(s) they use" if helpers else "")
    head = [f"// {APP_NAME} — {count}, downloaded {stamp}",
            "// Each rule keeps its own licence. Rule — source, licence, author, reference:"]
    head += [f"//   {r['name']} — {_yara_credit(r)}" for r in selected]
    if helpers:
        head.append(f"// Helper rules included because a rule above uses them: {', '.join(helpers)}")
    head += [f"// Left out: {name} — {why} (a YARA ruleset needs unique names)" for name, why in left_out]
    out = "\n".join(head) + "\n\n"
    if imports:
        out += "".join(f'import "{m}"\n' for m in imports) + "\n"
    return out + "\n\n".join(b.strip("\r\n") for b in blocks.values()) + "\n"


def _file_stem(rule: dict) -> str:
    """A Windows-safe stem (reserved device names such as con/nul/com1 are prefixed) from the rule id, else
    a slug of the title."""
    rid = str(rule.get("rule_id") or "")
    if rid:
        return _safe_stem(rid)
    return _safe_stem(re.sub(r"[^a-z0-9]+", "-", str(rule.get("title") or "").lower()).strip("-")[:80] or "rule")


def _sigma_zip(rules: list[dict]) -> bytes:
    """A .zip of <rule id or slug>.yml (exact text) plus LICENSES.txt."""
    buf = io.BytesIO()
    used: set[str] = {"licenses.txt"}
    lines = [f"{APP_NAME} — Sigma rules and their licences", ""]
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r in rules:
            if not isinstance(r.get("text"), str):
                raise ValueError(f"rule {r.get('title')}: rule text not available")
            stem, n = _file_stem(r), 2
            name = f"{stem}.yml"
            while name.lower() in used:
                name, n = f"{stem}-{n}.yml", n + 1
            used.add(name.lower())
            z.writestr(name, r["text"].encode("utf-8"))
            parts = [f"source {r['source']}", f"licence {_one_line(r.get('license')) or 'not stated'}"]
            if r.get("author"):
                parts.append(f"author {_one_line(r['author'])}")
            if r.get("reference"):
                parts.append(_one_line(r["reference"]))
            lines.append(f"{name}: {_one_line(r.get('title'))} — " + ", ".join(parts))
        if any(r["source"] == "sigmahq" for r in rules):
            lines += ["", "SigmaHQ rules: Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/sigma"]
        z.writestr("LICENSES.txt", ("\n".join(lines) + "\n").encode("utf-8"))
    return buf.getvalue()


# ---------- Window size and position, UI settings ----------

DEFAULT_SIZE = (1280, 800)      # no screen information (headless, very old pywebview)
MIN_SIZE = (1024, 640)
SCREEN_FRACTION = 0.9           # of the primary screen's work area
TITLE_GRIP = (120, 32)          # this much of the title bar must be on a screen to restore a saved position
TOP_SLACK = 8                   # px a restored window may sit above a screen's top edge
MINIMISED_AT = -30000           # Windows parks minimised windows at -32000
WINDOW_FILE = "window.json"
SETTINGS_FILE = "settings.json"
ZOOM_RANGE = (0.8, 1.5)


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


VIEWS = ("platform", "sigma", "yara")   # the platform menu's queries view or one of its Rules views
THEMES = ("dark", "light", "terminal", "crimson", "navy", "contrast")   # colour themes (style.css html[data-theme])

SETTING_RULES = {
    "zoom": lambda v: _num(v) and ZOOM_RANGE[0] - 1e-9 <= v <= ZOOM_RANGE[1] + 1e-9,
    "view": lambda v: isinstance(v, str) and v in VIEWS,
    "theme": lambda v: isinstance(v, str) and v in THEMES,
    "start": lambda v: v in ("home", "techniques"),   # the page Artemis opens on
}


def _read_json_dict(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def load_settings(base) -> dict:
    """Valid UI settings from settings.json in the data dir; unknown keys and bad values are dropped."""
    data = _read_json_dict(Path(base) / SETTINGS_FILE)
    return {k: v for k, v in data.items() if k in SETTING_RULES and SETTING_RULES[k](v)}


def save_settings(base, settings: dict) -> None:
    _atomic_write(Path(base) / SETTINGS_FILE, json.dumps(settings, indent=2, sort_keys=True) + "\n")


def _rect(obj):
    """(x, y, width, height) of a pywebview Screen, its work-area frame (WinForms Rectangle) or a
    plain object; None when the attributes are missing or unreadable."""
    if obj is None:
        return None
    try:
        vals = []
        for low, cap in (("x", "X"), ("y", "Y"), ("width", "Width"), ("height", "Height")):
            v = getattr(obj, low, None)
            if v is None:
                v = getattr(obj, cap, None)
            if not _num(v):
                return None
            vals.append(int(v))
    except Exception:
        return None
    return tuple(vals) if vals[2] > 0 and vals[3] > 0 else None


def _work_area(screen):
    try:
        frame = getattr(screen, "frame", None)
    except Exception:
        frame = None
    return _rect(frame) or _rect(screen)


def _saved_rect(saved):
    """(x, y, width, height) of a saved geometry; x and y are None when only the size was saved
    (position unknown). None when the size is missing or bad, or only one of x/y is set."""
    if not isinstance(saved, dict):
        return None
    w, h, x, y = (saved.get(k) for k in ("width", "height", "x", "y"))
    if not (_num(w) and _num(h)) or w <= 0 or h <= 0:
        return None
    if x is None and y is None:
        return (None, None, int(w), int(h))
    if not (_num(x) and _num(y)):
        return None
    return (int(x), int(y), int(w), int(h))


def _grip_on(area, x, y, w) -> bool:
    """The title-bar strip of a window at x, y (width w) overlaps `area` enough to drag it. A window
    up to TOP_SLACK px above the top edge counts (Windows' invisible resize border)."""
    ax, ay, aw, ah = area
    overlap = min(x + w, ax + aw) - max(x, ax)
    return overlap >= TITLE_GRIP[0] and ay - TOP_SLACK <= y <= ay + ah - TITLE_GRIP[1]


def _centred(area, w, h):
    ax, ay, aw, ah = area
    return ax + (aw - w) // 2, ay + (ah - h) // 2


def initial_geometry(screens, saved, screen_scale: float = 1.0) -> dict:
    """Window geometry {x, y, width, height, maximized} in logical pixels. `screens` are in their own
    units: logical (`screen_scale` 1) or physical (`screen_scale` = the DPI scale, released pywebview on a
    DPI-aware process). A saved geometry wins while its title bar is still on one of the screens (clamped
    to that screen and to MIN_SIZE, x/y moved back on when the size was clamped); a saved size without a
    position is centred on the primary screen. Otherwise 90 % of the primary screen's work area, at least
    MIN_SIZE but never larger than the screen, centred. No usable screen: DEFAULT_SIZE and x/y None. Pure."""
    f = screen_scale if _num(screen_scale) and screen_scale > 0 else 1.0
    areas = []
    for s in screens or []:
        a = _work_area(s)
        if a:
            areas.append(tuple(int(round(v / f)) for v in a))
    rect = _saved_rect(saved)
    if rect and areas:
        x, y, w, h = rect
        maximized = saved.get("maximized") is True
        if x is None:
            ax, ay, aw, ah = areas[0]
            w, h = min(max(w, MIN_SIZE[0]), aw), min(max(h, MIN_SIZE[1]), ah)
            cx, cy = _centred(areas[0], w, h)
            return {"x": cx, "y": cy, "width": w, "height": h, "maximized": maximized}
        for area in areas:
            if _grip_on(area, x, y, w):
                ax, ay, aw, ah = area
                cw, ch = min(max(w, MIN_SIZE[0]), aw), min(max(h, MIN_SIZE[1]), ah)
                if cw != w:
                    x = max(ax, min(x, ax + aw - cw))
                if ch != h:
                    y = max(ay - TOP_SLACK, min(y, ay + ah - ch))
                return {"x": x, "y": y, "width": cw, "height": ch, "maximized": maximized}
    if not areas:
        return {"x": None, "y": None, "width": DEFAULT_SIZE[0], "height": DEFAULT_SIZE[1], "maximized": False}
    ax, ay, aw, ah = areas[0]
    w = min(max(round(aw * SCREEN_FRACTION), MIN_SIZE[0]), aw)
    h = min(max(round(ah * SCREEN_FRACTION), MIN_SIZE[1]), ah)
    cx, cy = _centred(areas[0], w, h)
    return {"x": cx, "y": cy, "width": w, "height": h, "maximized": False}


def _detect_dpi():
    """(scale, dpi_aware) of this process on Windows: scale from GetScaleFactorForDevice(0) / 100 (the
    factor released pywebview multiplies positions by), None when unknown. Elsewhere (None, False)."""
    if sys.platform != "win32":
        return None, False
    scale, aware = None, False
    try:
        import ctypes
        try:
            v = ctypes.windll.shcore.GetScaleFactorForDevice(0) / 100
            scale = v if _num(v) and v > 0 else None
        except Exception:
            scale = None
        try:
            aware = bool(ctypes.windll.user32.IsProcessDPIAware())
        except Exception:
            aware = False
    except Exception:
        pass
    return scale, aware


def window_units(screens, platform: str, dpi) -> dict:
    """How pywebview's numbers relate to logical pixels, as divisors: logical = native / factor.
    - pywebview with Screen.scale (after 6.1): everything is logical.
    - Released pywebview 5.x/6.x on Windows: screens are physical once the process is DPI-aware, the
      window size goes in and comes out physical, the position goes in logical (pywebview multiplies it by
      the scale) and comes out physical. `pos` None: the scale is unknown, so only the size is kept.
    - Other platforms: logical."""
    if any(_num(getattr(s, "scale", None)) for s in (screens or [])):
        return {"screen": 1.0, "size": 1.0, "pos": 1.0, "legacy": False}
    if platform != "win32":
        return {"screen": 1.0, "size": 1.0, "pos": 1.0, "legacy": False}
    scale, aware = dpi if isinstance(dpi, tuple) and len(dpi) == 2 else (None, False)
    if not (_num(scale) and scale > 0):
        return {"screen": 1.0, "size": 1.0, "pos": None, "legacy": True}
    return {"screen": float(scale) if aware else 1.0, "size": float(scale), "pos": float(scale), "legacy": True}


class WindowKeeper:
    """Remembers the window's normal (not maximised) size and position, in logical pixels, and whether
    it is maximised, in window.json in the data dir.
    - `changed()` is wired to resized/moved and saves after `delay` seconds of quiet (None: read at
      once, saved at flush); `close()` runs on closing.
    - Maximised and minimised come from the maximized/restored/minimized events, never from
      `window.maximized`: released pywebview sets that attribute once and never updates it.
    - `units` (from window_units) turns pywebview's numbers into logical pixels; on released pywebview
      the window's own scale (native.scale_factor) is preferred. With an unknown scale the position is
      not kept (x/y null), only the size, so a restore can never drift.
    Never raises: a window that is gone or a data dir that can't be written just isn't saved."""

    def __init__(self, base, delay: float | None = 0.6, units: dict | None = None):
        self._path = Path(base) / WINDOW_FILE
        self._delay = delay
        self._units = units or {"screen": 1.0, "size": 1.0, "pos": 1.0, "legacy": False}
        self._window = None
        self._normal = None
        self._maximized = False
        self._minimized = False
        self._timer = None
        self._lock = threading.Lock()

    @staticmethod
    def load(base):
        data = _read_json_dict(Path(base) / WINDOW_FILE)
        return data if _saved_rect(data) else None

    def attach(self, window) -> None:
        self._window = window

    def start_from(self, geo: dict) -> None:
        """The geometry the window was created with (logical), saved again if nothing changes."""
        if geo.get("width") and geo.get("height"):
            known = geo.get("x") is not None and self._units.get("pos") is not None
            self._normal = (geo["x"] if known else None, geo["y"] if known else None, geo["width"], geo["height"])
            self._maximized = bool(geo.get("maximized"))

    def on_maximized(self) -> None:
        self._maximized, self._minimized = True, False
        self.changed()

    def on_restored(self) -> None:
        self._maximized, self._minimized = False, False
        self.changed()

    def on_minimized(self) -> None:
        self._minimized = True

    def _scale(self, key):
        f = self._units.get(key)
        if f is None:
            return None
        if self._units.get("legacy"):
            try:
                native = getattr(self._window, "native", None)
                v = getattr(native, "scale_factor", None)
                if _num(v) and v > 0:
                    return float(v)
            except Exception:
                pass
        return float(f)

    def _capture(self) -> None:
        if self._maximized or self._minimized:
            return
        try:
            rect = _rect(self._window)
        except Exception:
            rect = None
        if not rect or rect[0] <= MINIMISED_AT or rect[1] <= MINIMISED_AT:
            return
        x, y, w, h = rect
        size_f = self._scale("size") or 1.0
        pos_f = self._scale("pos")
        lw, lh = int(round(w / size_f)), int(round(h / size_f))
        if pos_f is None:
            self._normal = (None, None, lw, lh)
        else:
            self._normal = (int(round(x / pos_f)), int(round(y / pos_f)), lw, lh)

    def _settled(self) -> None:
        self._capture()
        self.flush()

    def changed(self) -> None:
        # Read once events go quiet: maximise/restore move and resize the window in several steps.
        if self._delay is None:
            self._capture()
            return
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(self._delay, self._settled)
            self._timer.daemon = True
            self._timer.start()

    def close(self) -> None:
        """On window close: take in a change still waiting for its quiet period, then save."""
        with self._lock:
            pending = self._timer is not None
        if pending:
            self._capture()
        self.flush()

    def flush(self) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            if not self._normal:
                return
            x, y, w, h = self._normal
            data = {"x": x, "y": y, "width": w, "height": h, "maximized": self._maximized}
            try:
                _atomic_write(self._path, json.dumps(data, indent=2) + "\n")
            except Exception:
                pass


# Re-fire the page's own pywebviewready handler once the document has loaded,
# in case pywebview's event fired before app.js registered its listener. The
# handler re-inits with the existing payload, so this is idempotent.
_REINIT_JS = ("if (window.pywebview && window.pywebview.api) "
              "window.dispatchEvent(new Event('pywebviewready'));")


def run_desktop() -> int:
    try:
        import webview
    except ImportError:
        print(INSTALL_HINT)
        return 2
    base = data_dir()
    payload, store = build_payload(resource_path("content"), override_dir(), my_dir=base)
    # url= to a temp file (not html=): gives the page a real file:// origin, and
    # render_html output is fully self-contained so nothing else is needed.
    tmp = Path(tempfile.mkdtemp(prefix="artemis-")) / "artemis.html"
    # UI settings (zoom) ride in the desktop payload so the first paint is already at the user's zoom.
    tmp.write_text(render_html({**payload, "settings": load_settings(base)}), encoding="utf-8")
    api = Api(store=store, data_dir=base)
    try:
        screens = list(getattr(webview, "screens", None) or [])
    except Exception:
        screens = []
    units = window_units(screens, sys.platform, _detect_dpi())
    geo = initial_geometry(screens, WindowKeeper.load(base), units["screen"])
    # Position goes in logical on every pywebview; the size in the window's own units (physical on
    # released pywebview for Windows). Unknown scale: let pywebview place the window.
    size_f = units["size"]
    known_pos = units["pos"] is not None and geo["x"] is not None
    opts = {"width": int(round(geo["width"] * size_f)), "height": int(round(geo["height"] * size_f)),
            "x": geo["x"] if known_pos else None, "y": geo["y"] if known_pos else None,
            "min_size": (int(round(MIN_SIZE[0] * size_f)), int(round(MIN_SIZE[1] * size_f))),
            "maximized": geo["maximized"], "background_color": "#0a0f1c"}
    try:
        window = webview.create_window(APP_NAME, url=tmp.as_uri(), js_api=api, **opts)
    except TypeError:   # pywebview without `maximized`
        opts.pop("maximized")
        window = webview.create_window(APP_NAME, url=tmp.as_uri(), js_api=api, **opts)
    api._bind(window)
    keeper = WindowKeeper(base, units=units)
    keeper.attach(window)
    if geo["x"] is not None or units["pos"] is None:
        keeper.start_from(geo)
    for name, handler in (("resized", keeper.changed), ("moved", keeper.changed), ("maximized", keeper.on_maximized),
                          ("restored", keeper.on_restored), ("minimized", keeper.on_minimized)):
        event = getattr(window.events, name, None)
        if event is not None:
            event += handler
    window.events.closing += keeper.close
    window.events.loaded += lambda: window.evaluate_js(_REINIT_JS)
    webview.start()
    keeper.flush()   # covers a close that never fired `closing`; rewrites the same data otherwise
    return 0
