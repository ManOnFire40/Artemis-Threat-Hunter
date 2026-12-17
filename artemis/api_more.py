"""The desktop API for scheduled hunts, attack simulation checks, team mode, coverage over time,
detection-as-code, IOC enrichment and customer POC mode. Mixed into app.Api (pywebview exposes every public
method). Every method returns a dict and never raises: {"error": message} on failure."""
import json
import os
import sys
import threading
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from artemis import atomic as atomicmod
from artemis import brief_pdf
from artemis import cases as casemod
from artemis import coverage_history as covhist
from artemis import dac as dacmod
from artemis import enrich as enrichmod
from artemis import intel_store
from artemis import intel_targets
from artemis import ioc as iocmod
from artemis import poc as pocmod
from artemis import schedule as schedmod
from artemis import team as teammod
from artemis import vendor_rules as vrmod
from artemis.bundle import resource_path
from artemis.mysigma import export_sigma_entries
from artemis.siem import live as siem_live


def _err(exc) -> dict:
    return {"error": str(exc)}


class MoreApi:
    # ================================================================ helpers

    def _catalog(self) -> list:
        return self._card_store().technique_list()

    def _save_bytes(self, name: str, data: bytes) -> dict:
        path = self._ask("save", name)
        if path is None:
            return {"cancelled": True}
        with open(path, "wb") as fh:
            fh.write(data)
        return {"path": str(path)}

    def _save_report(self, fmt: str, stem: str, title: str, subtitle: str, blocks: list, kicker: str) -> dict:
        if fmt == "pdf":
            return self._save_bytes(f"{stem}.pdf", brief_pdf.render(kicker, title, subtitle, blocks, footer=kicker))
        return self.save_text(f"{stem}.md", brief_pdf.markdown(title, subtitle, blocks))

    def _connection_for(self, target_id: str):
        """(Connection, platform) for a target: the session's connection, else one from the environment
        variables (headless runs). Connection is None when neither is there."""
        v = self._target(target_id)
        platform = siem_live.run_platform(v.id, v.dialect)
        if platform is None:
            raise ValueError(siem_live.not_runnable_reason(v.dialect))
        conn = self._live.get(platform)
        if conn is None:
            opts = schedmod.env_connection_options(platform)
            if opts is not None:
                conn = siem_live.Connection(platform, opts, opener=self._live_opener)
        return conn, platform

    def _run_query(self, target_id: str, query: str, window: str, limit: int) -> dict:
        conn, platform = self._connection_for(target_id)
        if conn is None:
            raise schedmod.Skipped(f"not connected to {siem_live.PLATFORMS[platform]['label']}: connect it in Artemis, "
                                   f"or set ARTEMIS_{platform.upper()}_TOKEN for scheduled runs")
        return conn.run(query, self._target(target_id).dialect, window, limit)

    def _labels(self) -> dict:
        return {v.id: v.label for v in self._versions()}

    MORE_LINK_HOSTS = {"www.virustotal.com": "/gui/", "www.abuseipdb.com": "/check/", "www.shodan.io": "/host/",
                       "github.com": "/redcanaryco/atomic-red-team/"}

    def more_open_link(self, url: str) -> dict:
        """Open an enrichment result (VirusTotal, AbuseIPDB, Shodan) or an Atomic Red Team test page in the browser."""
        try:
            import urllib.parse
            import webbrowser
            parts = urllib.parse.urlsplit(str(url))
            prefix = self.MORE_LINK_HOSTS.get(parts.hostname or "")
            if parts.scheme != "https" or prefix is None or not parts.path.startswith(prefix) or parts.username or parts.port:
                raise ValueError("only VirusTotal, AbuseIPDB, Shodan and Atomic Red Team pages can be opened here")
            if not webbrowser.open(parts.geturl(), new=2):
                raise ValueError("no web browser found")
            return {"ok": True}
        except Exception as exc:
            return _err(exc)

    # ================================================================ scheduled hunts

    def schedule_list(self) -> dict:
        """The schedules (with next run, platform and whether it is connected), the morning summary and the
        commands that set up a nightly run outside the app."""
        try:
            base = self._need_data()
            data = schedmod.load(base)
            labels = self._labels()
            now = datetime.now().astimezone()
            hunts = []
            for h in data["hunts"]:
                try:
                    conn, platform = self._connection_for(h["target_id"])
                    ready, plat_label = conn is not None, siem_live.PLATFORMS[platform]["label"]
                except Exception:
                    ready, plat_label = False, ""
                hunts.append({**h, "label": labels.get(h["target_id"], h["target_id"]), "connected": ready,
                              "platform_label": plat_label, "next_run": self._next_run(h, now)})
            job = getattr(self, "_sched_job", None) or {}
            exe = sys.executable
            frozen = getattr(sys, "frozen", False)
            return {"hunts": hunts, "summary": schedmod.summary(base), "running": bool(job.get("running")),
                    "current": job.get("current"), "windows": list(schedmod.WINDOWS), "days": list(schedmod.DAYS),
                    "task": schedmod.task_command(exe, exe if frozen else None),
                    "env": [f"ARTEMIS_{p.upper()}_URL / ARTEMIS_{p.upper()}_TOKEN" for p in schedmod.ENV_PLATFORMS]}
        except Exception as exc:
            return _err(exc)

    @staticmethod
    def _next_run(h, now):
        if not h.get("enabled", True):
            return None
        if schedmod.due([h], now):
            return "due now"
        hh, mm = (int(x) for x in h["time"].split(":"))
        from datetime import timedelta
        for add in range(0, 8):
            slot = (now + timedelta(days=add)).replace(hour=hh, minute=mm, second=0, microsecond=0)
            if slot > now and schedmod.DAYS[slot.weekday()] in h.get("days", schedmod.DAYS):
                return slot.strftime("%a %d %b %H:%M")
        return None

    def schedule_save(self, hunt: dict) -> dict:
        try:
            saved = schedmod.upsert(self._need_data(), hunt or {}, {v.id for v in self._versions()})
            return {"hunt": saved}
        except Exception as exc:
            return _err(exc)

    def schedule_delete(self, hunt_id: str) -> dict:
        try:
            schedmod.delete(self._need_data(), hunt_id)
            return {"ok": True}
        except Exception as exc:
            return _err(exc)

    def schedule_run_now(self, hunt_id: str) -> dict:
        """Run one schedule now (read-only), as the nightly run would; stored and counted like it."""
        try:
            base = self._need_data()
            h = next((x for x in schedmod.load(base)["hunts"] if x["id"] == hunt_id), None)
            if h is None:
                raise ValueError("no such scheduled hunt")
            conn, platform = self._connection_for(h["target_id"])
            if conn is None:
                return {"error": f"connect to {siem_live.PLATFORMS[platform]['label']} first", "need": platform}
            return {"run": schedmod.run_one(base, hunt_id, self._run_query)}
        except Exception as exc:
            return _err(exc)

    def schedule_tick(self) -> dict:
        """Called by the page every minute: starts the due schedules whose platform is connected, one after
        the other in the background. Due schedules without a connection wait (they are listed)."""
        try:
            base = self._need_data()
            job = self.__dict__.setdefault("_sched_job", {"running": False})
            if job.get("running"):
                return {"running": True, "current": job.get("current")}
            due = schedmod.due(schedmod.load(base)["hunts"], datetime.now().astimezone())
            ready, waiting = [], []
            for h in due:
                try:
                    conn, _ = self._connection_for(h["target_id"])
                except Exception:
                    conn = None
                (ready if conn is not None else waiting).append(h)
            if ready:
                job.update(running=True, current=None, done=0, total=len(ready))
                threading.Thread(target=self._sched_worker, args=(base, [h["id"] for h in ready]), daemon=True).start()
            return {"running": bool(ready), "started": len(ready), "waiting": [h["title"] for h in waiting]}
        except Exception as exc:
            return _err(exc)

    def _sched_worker(self, base, ids):
        job = self._sched_job
        try:
            for hid in ids:
                job["current"] = hid
                try:
                    schedmod.run_one(base, hid, self._run_query)
                except Exception:
                    pass
                job["done"] = job.get("done", 0) + 1
        finally:
            job.update(running=False, current=None, finished=datetime.now(timezone.utc).isoformat())

    def schedule_summary(self) -> dict:
        try:
            return {"summary": schedmod.summary(self._need_data()), "labels": self._labels()}
        except Exception as exc:
            return _err(exc)

    def schedule_mark_read(self) -> dict:
        try:
            schedmod.mark_read(self._need_data())
            return {"summary": schedmod.summary(self._need_data())}
        except Exception as exc:
            return _err(exc)

    def schedule_run_get(self, ref: str) -> dict:
        try:
            return {"run": schedmod.get_run(self._need_data(), ref)}
        except Exception as exc:
            return _err(exc)

    def schedule_summary_export(self, fmt: str = "md") -> dict:
        try:
            s = schedmod.summary(self._need_data())
            labels = self._labels()
            if fmt != "pdf":
                return self.save_text("scheduled-hunts-summary.md", schedmod.markdown(s, labels))
            blocks = [("tiles", [(s["new_hits"], "new hits"), (s["with_new"], "hunts with new hits"),
                                 (s["runs"], "runs"), (s["failed"], "failed")]),
                      ("h", "Scheduled hunts"),
                      ("table", ["Hunt", "Platform", "Rows", "New", "Status"],
                       [[x["title"], labels.get(x["target_id"], x["target_id"]), x["count"], x["new"],
                         ("failed: " + (x["error"] or "")) if x["status"] == "error" else x["status"]] for x in s["lines"]],
                       [0.36, 0.22, 0.1, 0.1, 0.22])]
            return self._save_bytes("scheduled-hunts-summary.pdf", brief_pdf.render(
                "Artemis · Scheduled hunts", "Morning summary", f"Runs since {s['since'][:16].replace('T', ' ')} UTC",
                blocks, footer="Scheduled hunts"))
        except Exception as exc:
            return _err(exc)

    def schedule_to_case(self, ref: str, case_id: str | None = None, only_new: bool = True) -> dict:
        """Save a run's rows (the new ones by default) to a case; a new case when case_id is empty."""
        try:
            base = self._need_data()
            run = schedmod.get_run(base, ref)
            rows = run.get("rows") or []
            if only_new:
                rows = [rows[i] for i in run.get("new_rows") or [] if i < len(rows)]
            if not rows:
                raise ValueError("this run has no new rows to save")
            if not case_id:
                case_id = casemod.save(base, {"name": f"Scheduled hunt: {run['title']}"[:120]})["id"]
            label = self._labels().get(run["target_id"], run["target_id"])
            case = casemod.add_hits(base, case_id, {
                "title": run["title"], "technique_id": run.get("technique_id") or "", "target_id": run["target_id"],
                "platform_label": label, "query": run["query"], "window_label": f"scheduled, {run['window']}",
                "count": len(rows), "columns": run.get("columns") or [], "rows": rows[:casemod.MAX_ROWS]})
            return {"case": case}
        except Exception as exc:
            return _err(exc)

    # ================================================================ attack simulation (Atomic Red Team)

    def _atomic_index(self):
        cache = getattr(self, "_atomic_cache", None)
        if cache is None:
            cache = self._atomic_cache = atomicmod.load_index(resource_path("content"), self._data_dir)
        return cache

    def atomic_tests(self, technique_id: str, target_id: str, os_name: str | None = None) -> dict:
        """The Atomic tests for a technique, the platform's hunt queries for it and the checks done so far."""
        try:
            idx = self._atomic_index()
            res = atomicmod.tests_for(idx, technique_id, os_name or None)
            tid = res["technique_id"]
            cards = [c for c in self._card_store().get_cards(target_id, tid) if c.get("query")]
            checks = [v for v in atomicmod.list_validations(self._data_dir) if v["technique_id"] == tid] \
                if self._data_dir else []
            names = self._technique_names()
            return {**res, "name": (names.get(tid) or {}).get("name", tid), "cards": cards,
                    "checks": sorted(checks, key=lambda v: v.get("checked_at") or "", reverse=True)[:50],
                    "index_built": idx.get("built"), "updated_copy": idx.get("updated_copy", False)}
        except Exception as exc:
            return _err(exc)

    def atomic_check(self, entry: dict) -> dict:
        """Check a hunt after running an Atomic test. mode "live": run the query over the time since the test
        (read-only) and record caught (rows found) or missed. Otherwise record the result the analyst gives."""
        try:
            base = self._need_data()
            entry = dict(entry or {})
            run = None
            if entry.get("mode") == "live":
                window = atomicmod.window_for(entry.get("ran_at"))
                run = self._run_query(entry.get("target_id"), entry.get("query") or "", window, 100)
                entry["hits"] = run.get("count", 0)
                entry["result"] = "caught" if run.get("count") else "missed"
            check = atomicmod.record(base, entry)
            return {"check": check, "run": run}
        except schedmod.Skipped as exc:
            return {"error": str(exc), "need": "connection"}
        except Exception as exc:
            return _err(exc)

    def atomic_delete(self, check_id: str) -> dict:
        try:
            atomicmod.delete_validation(self._need_data(), check_id)
            return {"ok": True}
        except Exception as exc:
            return _err(exc)

    def atomic_overview(self, target_id: str | None = None) -> dict:
        """Every technique checked (latest result per platform) and the index in use."""
        try:
            idx = self._atomic_index()
            names = self._technique_names()
            st = atomicmod.status(self._data_dir, target_id) if self._data_dir else {}
            rows = [{"technique_id": t, "name": (names.get(t) or {}).get("name", t), **s} for t, s in st.items()]
            rows.sort(key=lambda r: r.get("last") or "", reverse=True)
            return {"rows": rows, "caught": sum(1 for r in rows if r["result"] == "caught"),
                    "missed": sum(1 for r in rows if r["result"] == "missed"),
                    "index": {"built": idx.get("built"), "techniques": len(idx.get("techniques") or {}),
                              "tests": sum(len(t["tests"]) for t in (idx.get("techniques") or {}).values()),
                              "updated_copy": idx.get("updated_copy", False)},
                    "with_tests": sorted(idx.get("techniques") or {})}
        except Exception as exc:
            return _err(exc)

    def atomic_update(self) -> dict:
        """Download the current Atomic Red Team index from GitHub and keep it in the data folder."""
        try:
            req = urllib.request.Request(atomicmod.INDEX_URL, headers={"User-Agent": "ArtemisThreatHunter"})
            opener = getattr(self, "_atomic_opener", None)
            resp = opener(req, 60) if opener else urllib.request.urlopen(req, timeout=60)  # noqa: S310
            with resp:
                text = resp.read().decode("utf-8")
            doc = atomicmod.build_index(text)
            atomicmod.save_index(self._need_data(), doc)
            self._atomic_cache = None
            return {"techniques": len(doc["techniques"]), "tests": sum(len(t["tests"]) for t in doc["techniques"].values())}
        except Exception as exc:
            return _err(exc)

    # ================================================================ coverage over time

    def _coverage_snapshot(self) -> dict:
        base = self._need_data()
        store = self._card_store()
        platforms, validated, library = {}, {}, {}
        rules = vrmod.list_rules(base)
        for v in self._versions():
            if not v.supported:
                continue
            platforms[v.id] = {"label": v.label, "covered": list(store.coverage(v.id))}
            st = atomicmod.status(base, v.id)
            validated[v.id] = [t for t, s in st.items() if s["result"] == "caught"]
            library[v.id] = sorted({t for r in rules if r.get("target_id") == v.id for t in r.get("techniques") or []})
        return covhist.take(base, platforms, self._catalog(), validated, library)

    def coverage_history(self, target_id: str, snapshot: bool = True) -> dict:
        """Month-by-month coverage for one platform; takes today's snapshot first (once a day)."""
        try:
            base = self._need_data()
            if snapshot and not covhist.taken_today(base):
                self._coverage_snapshot()
            h = covhist.history(base, target_id, self._catalog())
            return {**h, "label": self._labels().get(target_id, target_id)}
        except Exception as exc:
            return _err(exc)

    def coverage_snapshot(self) -> dict:
        try:
            snap = self._coverage_snapshot()
            return {"month": snap["month"], "taken": snap["taken"]}
        except Exception as exc:
            return _err(exc)

    def coverage_report(self, target_id: str, fmt: str = "pdf") -> dict:
        """The management report: coverage by tactic month by month (PDF or Markdown), or the numbers (CSV)."""
        try:
            base = self._need_data()
            if not covhist.taken_today(base):
                self._coverage_snapshot()
            cat = self._catalog()
            h = covhist.history(base, target_id, cat)
            label = self._labels().get(target_id, target_id)
            if fmt == "csv":
                return self.save_text(f"coverage-over-time-{target_id}.csv", covhist.csv_text(h))
            names = {t["id"]: t["name"] for t in cat}
            span = f"{h['months'][0]['month']} to {h['months'][-1]['month']}" if h["months"] else "no snapshot yet"
            return self._save_report(fmt, f"coverage-over-time-{target_id}", f"ATT&CK coverage over time: {label}",
                                     f"Threat hunting coverage, {span}", covhist.blocks(h, label, names),
                                     "Artemis · Coverage report")
        except Exception as exc:
            return _err(exc)

    # ================================================================ detection-as-code

    def dac_sources(self) -> dict:
        """What can be exported: rule library rules per platform, your hunts and your Sigma rules."""
        try:
            base = self._need_data()
            labels = self._labels()
            rules = vrmod.list_rules(base)
            per = {}
            for r in rules:
                per[r["target_id"]] = per.get(r["target_id"], 0) + 1
            mine = sum(1 for p in (base / "my-hunts").glob("*.yaml")) if (base / "my-hunts").is_dir() else 0
            sigma = len(export_sigma_entries(base / "my-sigma")) if (base / "my-sigma").is_dir() else 0
            cfg = self._dac_cfg()
            return {"library": [{"target_id": t, "label": labels.get(t, t), "count": n} for t, n in sorted(per.items())],
                    "hunt_files": mine, "sigma": sigma, "folder": cfg.get("folder", ""),
                    "targets": [{"id": v.id, "label": v.label} for v in self._versions() if v.supported]}
        except Exception as exc:
            return _err(exc)

    def _dac_cfg(self) -> dict:
        try:
            return json.loads((self._need_data() / "dac.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def dac_choose_folder(self) -> dict:
        try:
            folder = self._ask("folder")
            return {"cancelled": True} if folder is None else {"folder": str(folder)}
        except Exception as exc:
            return _err(exc)

    def dac_export(self, folder: str, options: dict) -> dict:
        """Write the repository layout (see artemis/dac.py) and run its checks. options: {"library": bool,
        "hunt_targets": [target ids your own hunts are written for], "sigma": bool, "author": str}."""
        try:
            base = self._need_data()
            options = options or {}
            labels = {v.id: v for v in self._versions()}
            validations = atomicmod.list_validations(base)
            caught = {}
            for v in validations:
                if v["result"] == "caught" and v.get("test_guid"):
                    caught.setdefault((v.get("target_id"), v["technique_id"]), []).append(
                        {"test": v.get("test_name"), "guid": v["test_guid"], "checked": v.get("checked_at")})
            author = str(options.get("author") or "")[:120]
            items = []
            if options.get("library"):
                for r in vrmod.list_rules(base):
                    v = labels.get(r["target_id"])
                    if v is None:
                        continue
                    items.append({"id": r["id"], "title": r["title"], "platform": v.id, "platform_label": v.label,
                                  "dialect": v.dialect, "techniques": r.get("techniques") or [], "query": r["query"],
                                  "description": r.get("description") or "", "event": r.get("event") or "",
                                  "author": author, "source": "rule library",
                                  "validation": sum((caught.get((v.id, t), []) for t in r.get("techniques") or []), [])})
            store = self._card_store()
            for tid_target in options.get("hunt_targets") or []:
                v = labels.get(tid_target)
                if v is None:
                    continue
                for c in store.target_cards(v.id):
                    if c.get("source") != "mine" or not c.get("query"):
                        continue
                    items.append({"id": f"{c.get('hunt_id') or c['technique_id']}-{v.id}", "title": c["title"],
                                  "platform": v.id, "platform_label": v.label, "dialect": v.dialect,
                                  "techniques": [c["technique_id"]], "query": c["query"],
                                  "description": c.get("description") or "", "false_positives": c.get("false_positives") or "",
                                  "level": c.get("level"), "status": c.get("status"), "author": c.get("author") or author,
                                  "source": "my hunts", "validation": caught.get((v.id, c["technique_id"]), [])})
            sigma = []
            if options.get("sigma") and (base / "my-sigma").is_dir():
                for e in export_sigma_entries(base / "my-sigma"):
                    if isinstance(e.get("text"), str):
                        sigma.append({"id": e.get("rule_id") or e.get("id"), "title": e.get("title") or e.get("rule_id"),
                                      "text": e["text"]})
            res = dacmod.export(folder, items, sigma)
            res["problems"] = dacmod.check(folder)
            res["detections"], res["sigma"] = len(items), len(sigma)
            (base / "dac.json").write_text(json.dumps({"folder": str(folder)}) + "\n", encoding="utf-8")
            return res
        except Exception as exc:
            return _err(exc)

    def dac_commit(self, folder: str, message: str, author: str = "") -> dict:
        try:
            return dacmod.commit(folder, message, author)
        except Exception as exc:
            return _err(exc)

    def dac_push(self, folder: str) -> dict:
        try:
            return dacmod.push(folder)
        except Exception as exc:
            return _err(exc)

    # ================================================================ team mode

    def team_info(self) -> dict:
        try:
            base = self._need_data()
            cfg = teammod.load_config(base)
            out = {"config": {k: cfg[k] for k in ("folder", "mode", "name", "kinds", "last_sync", "conflicts")},
                   "kinds": [{"id": k, "label": v[1]} for k, v in teammod.KINDS.items()]}
            if cfg["folder"]:
                try:
                    p = teammod.plan(base, cfg)
                    out["plan"] = {"publish": p["publish"], "pull": p["pull"], "conflicts": p["conflicts"], "same": p["same"]}
                except Exception as exc:
                    out["plan_error"] = str(exc)
                out["history"] = teammod.history(base, 100)
                if cfg["mode"] == "git":
                    try:
                        out["git_log"] = teammod.git_log(base, 30)
                    except Exception as exc:
                        out["git_error"] = str(exc)
            return out
        except Exception as exc:
            return _err(exc)

    def team_choose_folder(self) -> dict:
        return self.dac_choose_folder()

    def team_setup(self, folder: str, name: str, mode: str = "folder", kinds: list | None = None) -> dict:
        try:
            teammod.configure(self._need_data(), folder, name, mode, kinds)
            return self.team_info()
        except Exception as exc:
            return _err(exc)

    def team_leave(self) -> dict:
        try:
            p = self._need_data() / teammod.CONFIG
            if p.exists():
                p.unlink()
            return self.team_info()
        except Exception as exc:
            return _err(exc)

    def team_sync(self, resolve: dict | None = None) -> dict:
        """Publish and pull; when anything was pulled, the rebuilt payload comes back so the page refreshes."""
        try:
            if busy := self._import_busy():
                return busy
            res = teammod.sync(self._need_data(), resolve=resolve or {})
            if res["pulled"]:
                payload, self._store = self._rebuild()
                res["payload"] = payload
            res["info"] = self.team_info()
            return res
        except Exception as exc:
            return _err(exc)

    def team_push(self) -> dict:
        try:
            return {"step": teammod.push(self._need_data())}
        except Exception as exc:
            return _err(exc)

    # ================================================================ IOC enrichment

    def enrich_info(self) -> dict:
        try:
            return enrichmod.info(self.__dict__.setdefault("_enrich_keys", {}))
        except Exception as exc:
            return _err(exc)

    def enrich_set_key(self, provider: str, key: str) -> dict:
        """Keep a key for this session only (memory). An empty key forgets it."""
        try:
            if provider not in enrichmod.PROVIDERS:
                raise ValueError("unknown service")
            key = (key or "").strip()
            if any(c in key for c in "\r\n "):
                raise ValueError("the key contains spaces or a line break: paste it again")
            keys = self.__dict__.setdefault("_enrich_keys", {})
            if key:
                keys[provider] = key
            else:
                keys.pop(provider, None)
            return self.enrich_info()
        except Exception as exc:
            return _err(exc)

    def enrich_start(self, text: str, providers: list | None = None) -> dict:
        """Look up the indicators in `text` in the background (VirusTotal's free API allows 4 a minute)."""
        try:
            job = self.__dict__.setdefault("_enrich_job", {"running": False})
            if job.get("running"):
                return {"error": "a lookup is running: wait for it to finish"}
            iocs = iocmod.parse_iocs(text or "")
            inds = [{"kind": k, "value": v} for k in iocmod.KINDS for v in iocs.values.get(k, [])]
            if not inds:
                raise ValueError("no indicators found")
            keys = dict(self.__dict__.setdefault("_enrich_keys", {}))
            job.clear()
            job.update(running=True, done=0, total=min(len(inds), enrichmod.MAX_PER_RUN), result=None, error=None)

            def work():
                try:
                    job["result"] = enrichmod.enrich(inds, keys, self._data_dir, opener=getattr(self, "_enrich_opener", None),
                                                     providers=providers,
                                                     progress=lambda n, t: job.update(done=n, total=t))
                except Exception as exc:  # shown in the window
                    job["error"] = str(exc)
                finally:
                    job["running"] = False

            threading.Thread(target=work, daemon=True).start()
            return self.enrich_progress()
        except Exception as exc:
            return _err(exc)

    def enrich_progress(self) -> dict:
        job = getattr(self, "_enrich_job", None) or {}
        return {"running": bool(job.get("running")), "done": job.get("done", 0), "total": job.get("total", 0),
                "result": job.get("result"), "error": job.get("error")}

    # ================================================================ customer POC mode

    def poc_info(self) -> dict:
        try:
            content = resource_path("content")
            out = {"targets": [{"id": v.id, "label": v.label, "group": v.group, "environment": v.id.startswith("env_")}
                               for v in self._versions() if v.supported],
                   "catalog": intel_targets.catalog(content)}
            if self._data_dir is not None:
                cfg = intel_store.load_config(self._data_dir, self._intel_map())
                out["mine"] = {"sectors": cfg["sectors"], "countries": cfg["countries"]}
            return out
        except Exception as exc:
            return _err(exc)

    def _poc_doc(self, options: dict) -> dict:
        options = options or {}
        v = self._target(options.get("target_id"))
        store = self._card_store()
        content = str(resource_path("content"))
        t = intel_targets.load(content)
        sectors = [s for s in options.get("sectors") or [] if s in t["sectors"]]
        countries = [c for c in options.get("countries") or [] if c in t["countries"]]
        sector_labels = [t["sectors"][s]["label"] for s in sectors]
        country_names = [t["countries"][c]["name"] for c in countries]

        def matches(actor):
            found_s, found_c = intel_targets.find(content, "", [str(actor.get("targets") or "")])
            if any(s in sectors for s in found_s):
                return True
            text = str(actor.get("targets") or "")
            found_c = intel_targets.find(content, text)[1]
            return any(c in countries for c in found_c)

        env = None
        if v.id.startswith("env_"):
            got = self.siem_get(v.id)
            if not got.get("error"):
                inv = got["inventory"]
                env = {"name": got.get("name"), "sources": [
                    [s.get("name"), ", ".join(f"{k}={val}" for k, val in (s.get("attrs") or {}).items())[:120]]
                    for s in inv.get("sources") or []]}
        validated = atomicmod.status(self._data_dir, v.id) if self._data_dir else {}
        return pocmod.build(options.get("customer") or "", v, self._catalog(), store.coverage(v.id),
                            lambda tid: store.get_cards(v.id, tid), options.get("detections") or None,
                            self._actor_profiles(), sectors, sector_labels, country_names, matches, validated, env,
                            bool(options.get("neutral")))

    def poc_preview(self, options: dict) -> dict:
        try:
            doc = self._poc_doc(options)
            return {"title": doc["title"], "subtitle": doc["subtitle"], "summary": doc["summary"],
                    "markdown": brief_pdf.markdown(doc["title"], doc["subtitle"], doc["blocks"])}
        except Exception as exc:
            return _err(exc)

    def poc_report(self, options: dict, fmt: str = "pdf") -> dict:
        """Build the tailored demo report and save it (PDF or Markdown)."""
        try:
            doc = self._poc_doc(options)
            stem = "poc-" + "".join(ch if ch.isalnum() else "-" for ch in (options.get("customer") or "customer").lower())[:40]
            out = self._save_report("pdf" if fmt == "pdf" else "md", stem, doc["title"], doc["subtitle"], doc["blocks"],
                                    "Artemis · Threat hunting readiness")
            out["summary"] = doc["summary"]
            return out
        except Exception as exc:
            return _err(exc)
