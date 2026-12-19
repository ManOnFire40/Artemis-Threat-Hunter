"""The desktop API for hunt playbooks, detection drift alerts, the read-only manager dashboard, the offline
(air-gapped) content bundle, and analyst roles with the audit log. Mixed into app.Api; every method returns a
dict and never raises: {"error": message} on failure."""
import functools
import json
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

from artemis import audit as auditmod
from artemis import brief_pdf
from artemis import cases as casemod
from artemis import coverage_history as covhist
from artemis import dashboard as dashmod
from artemis import drift as driftmod
from artemis import offline_bundle as offmod
from artemis import playbooks as pbmod
from artemis import schedule as schedmod
from artemis import team as teammod
from artemis.bundle import resource_path
from artemis.siem import profile as siem_profile


def _err(exc) -> dict:
    return {"error": str(exc)}


# What each role may do. Anything not listed only reads (browse, copy queries, build plans, save reports): every
# role may do it. A method listed under "settings" changes something only when it is given arguments.
ROLE_NEEDS = {
    "analyst": """actors_forget actors_import_files actors_install atomic_check atomic_delete atomic_update bulk_apply
        campaign_delete campaign_save campaign_set_status case_add_evidence case_add_hits case_delete case_note
        case_remove case_save case_tag delete_hunt delete_sigma delete_yara delete_yara_everywhere download_rules
        enrich_start gap_live gib_connect gib_pull import_hunts import_sigma intel_auto intel_case intel_import_files
        intel_refresh live_connect live_run malware_analyze_archive malware_analyze_files malware_delete malware_import_files
        malware_import_text malware_refresh pack_install replace_yara rule_health_live save_hunt save_sigma save_yara
        save_yara_multi schedule_delete schedule_run_now schedule_save schedule_to_case siem_delete siem_discover
        siem_save sync_apply sync_forget team_sync vlib_delete vlib_import vlib_save yara_sync_apply yara_sync_forget
        playbook_save playbook_delete playbook_start playbook_record playbook_run_delete drift_check
        drift_set_baseline offline_apply""",
    "lead": "live_export_confirm dac_commit dac_push team_push dashboard_start",
    "admin": "roles_update team_setup team_leave",
    "settings": "intel_settings malware_settings ai_settings enrich_set_key intel_set_keys malware_set_key ai_set_key",
}
_NEED = {name: role for role, names in ROLE_NEEDS.items() if role != "settings" for name in names.split()}
_SETTINGS = set(ROLE_NEEDS["settings"].split())
_NO_TARGET = ("key", "connect", "whoami", "archive")     # never write these methods' arguments into the log


class OpsApi:
    # ================================================================ roles and the audit log

    def _team_folder(self) -> str:
        if self._data_dir is None:
            return ""
        try:
            cfg = teammod.load_config(self._data_dir)
            return cfg["folder"] if cfg.get("folder") else ""
        except Exception:
            return ""

    def _roster(self) -> dict:
        return auditmod.load(self._data_dir, self._team_folder())

    def _me(self) -> tuple[str, str]:
        user = auditmod.current_user(self._data_dir)
        return user, auditmod.role_of(self._roster(), user)

    def _install_role_guard(self) -> None:
        """Wrap every method that changes something: the caller's role is checked first, and the action is written
        to the audit log once it is done (a refusal by role is logged too)."""
        if self._data_dir is None:
            return
        for name in list(_NEED) + sorted(_SETTINGS):
            orig = getattr(type(self), name, None)
            if orig is None:
                continue
            setattr(self, name, types.MethodType(_guarded(name, orig), self))

    def _audit(self, action: str, target: str = "", detail: str = "", ok: bool = True) -> None:
        if self._data_dir is None:
            return
        try:
            user, role = self._me()
            auditmod.record(self._data_dir, user, role, action, target, detail, ok, self._team_folder())
        except Exception:
            pass

    def roles_info(self) -> dict:
        try:
            base = self._need_data()
            roster = self._roster()
            user, role = self._me()
            return {"enabled": roster["enabled"], "people": roster["people"], "me": user, "my_role": role,
                    "team": bool(self._team_folder()),
                    "roles": [{"id": r, "label": auditmod.ROLE_LABELS[r], "hint": auditmod.ROLE_HINTS[r]}
                              for r in sorted(auditmod.ROLES, key=lambda r: -auditmod.ROLES[r])],
                    "needs": {k: v for k, v in _NEED.items()}, "audit_entries": len(auditmod.read(base, self._team_folder(), 100000))}
        except Exception as exc:
            return _err(exc)

    def roles_whoami(self, name: str) -> dict:
        """Who is at the keyboard on this computer (kept in the data folder)."""
        try:
            base = self._need_data()
            before = auditmod.current_user(base)
            n = auditmod.set_current_user(base, name)
            self._audit("whoami", n, f"was {before}")
            return self.roles_info()
        except Exception as exc:
            return _err(exc)

    def roles_update(self, changes: dict) -> dict:
        """Turn roles on or off and add, change or remove people (admin only)."""
        try:
            base = self._need_data()
            user, _ = self._me()
            new = auditmod.update_roster(self._roster(), changes or {}, user)
            auditmod.save(base, new, self._team_folder())
            return self.roles_info()
        except Exception as exc:
            return _err(exc)

    def audit_list(self, query: str = "", limit: int = 500) -> dict:
        try:
            base = self._need_data()
            return {"entries": auditmod.read(base, self._team_folder(), max(1, min(int(limit or 500), 5000)), query or ""),
                    "verify": auditmod.verify(base, self._team_folder()), "team": bool(self._team_folder())}
        except Exception as exc:
            return _err(exc)

    def audit_verify(self) -> dict:
        try:
            return auditmod.verify(self._need_data(), self._team_folder())
        except Exception as exc:
            return _err(exc)

    def audit_export(self) -> dict:
        try:
            entries = auditmod.read(self._need_data(), self._team_folder(), 1_000_000)
            return self.save_text("artemis-audit-log.csv", auditmod.csv_text(entries))
        except Exception as exc:
            return _err(exc)

    # ================================================================ hunt playbooks

    def playbook_list(self) -> dict:
        try:
            base = self._need_data()
            return {"playbooks": pbmod.all_playbooks(resource_path("content"), base), "runs": pbmod.runs(base),
                    "outcomes": [{"id": k, "label": v} for k, v in pbmod.OUTCOMES.items()]}
        except Exception as exc:
            return _err(exc)

    def playbook_get(self, playbook_id: str) -> dict:
        try:
            return pbmod.get(resource_path("content"), self._need_data(), playbook_id)
        except Exception as exc:
            return _err(exc)

    def playbook_save(self, playbook: dict) -> dict:
        """Save your own playbook (a copy of a built-in one under the same id replaces it in the list)."""
        try:
            pb = pbmod.save(self._need_data(), playbook or {})
            return {"playbook": pb, **self.playbook_list()}
        except Exception as exc:
            return _err(exc)

    def playbook_delete(self, playbook_id: str) -> dict:
        try:
            pbmod.delete(self._need_data(), playbook_id)
            return self.playbook_list()
        except Exception as exc:
            return _err(exc)

    def playbook_start(self, playbook_id: str, target_id: str, analyst: str = "") -> dict:
        try:
            base = self._need_data()
            pb = pbmod.get(resource_path("content"), base, playbook_id)
            v = self._target(target_id)
            return {"run": pbmod.start(base, pb, v.id, v.label, analyst or auditmod.current_user(base))}
        except Exception as exc:
            return _err(exc)

    def playbook_run_get(self, run_id: str) -> dict:
        try:
            run = pbmod.load_run(self._need_data(), run_id)
            return {"run": run, "verdict": pbmod.verdict(run)}
        except Exception as exc:
            return _err(exc)

    def playbook_stage_plan(self, playbook_id: str, stage: int, target_id: str, run_id: str = "") -> dict:
        """The hunt plan of one stage on a platform: the stage's techniques, data sources and queries in order."""
        try:
            base = self._need_data()
            pb = pbmod.load_run(base, run_id)["snapshot"] if run_id else pbmod.get(resource_path("content"), base, playbook_id)
            if not isinstance(stage, int) or not 0 <= stage < len(pb["stages"]):
                raise ValueError("unknown stage")
            st = pb["stages"][stage]
            plan = self.hypothesis_build(target_id, st["techniques"])
            if plan.get("error"):
                return plan
            plan["title"] = f"{pb['name']} · stage {stage + 1}: {st['title']}"
            if st.get("goal"):
                plan["statement"] = st["goal"] + " " + plan.get("statement", "")
            return plan
        except Exception as exc:
            return _err(exc)

    def playbook_record(self, run_id: str, stage: int, outcome: str, note: str = "") -> dict:
        try:
            run = pbmod.record(self._need_data(), run_id, stage, outcome, note)
            return {"run": run, "verdict": pbmod.verdict(run)}
        except Exception as exc:
            return _err(exc)

    def playbook_run_delete(self, run_id: str) -> dict:
        try:
            pbmod.delete_run(self._need_data(), run_id)
            return self.playbook_list()
        except Exception as exc:
            return _err(exc)

    def playbook_report(self, run_id: str, fmt: str = "pdf") -> dict:
        """The playbook run as a report (PDF or Markdown): verdict, each stage's outcome and its queries."""
        try:
            run = pbmod.load_run(self._need_data(), run_id)
            plans = []
            for i in range(len(run["stages"])):
                try:
                    plans.append(self.playbook_stage_plan(run["playbook"], i, run["target_id"], run_id))
                except Exception:
                    plans.append(None)
            title, sub, blocks = pbmod.report_blocks(run, plans)
            return self._save_report("pdf" if fmt == "pdf" else "md", f"playbook-{run['playbook']}", title, sub, blocks,
                                     "Artemis · Hunt playbook")
        except Exception as exc:
            return _err(exc)

    # ================================================================ detection drift

    def _drift_depends(self, prof: dict) -> dict:
        try:
            scheds = schedmod.load(self._data_dir)["hunts"]
        except Exception:
            scheds = []
        try:
            return driftmod.depends(self._card_store(), prof["id"], scheds, prof.get("fields") or {})
        except Exception:
            return {}

    def drift_info(self) -> dict:
        """The saved SIEM environments with their last drift check, and how many alerts are open."""
        try:
            base = self._need_data()
            latest = {r.get("profile_id"): r for r in driftmod.latest(base)}
            envs = []
            for p in siem_profile.list_profiles(base):
                last = latest.get(p["id"])
                envs.append({**p, "last": last})
            alerts = sum((r["counts"]["stopped"] + r["counts"]["dropped"] + r["counts"]["field"]) for r in latest.values())
            return {"environments": envs, "alerts": alerts}
        except Exception as exc:
            return _err(exc)

    def drift_check(self, profile_id: str, inventory: dict) -> dict:
        """Compare a fresh discovery (from siem_discover or siem_import) with the environment's baseline."""
        try:
            base = self._need_data()
            prof = siem_profile.load_profile(base, profile_id)
            if not isinstance(inventory, dict) or not inventory.get("sources") and not inventory.get("fields"):
                raise ValueError("run a discovery of this SIEM first (live, or import the export query results)")
            res = driftmod.check(prof, inventory, siem_profile.load_knowledge(resource_path("content")),
                                 self._drift_depends(prof))
            driftmod.save(base, profile_id, res)
            return res
        except Exception as exc:
            return _err(exc)

    def drift_history(self, profile_id: str) -> dict:
        try:
            return {"history": driftmod.history(self._need_data(), profile_id)}
        except Exception as exc:
            return _err(exc)

    def drift_set_baseline(self, profile_id: str, inventory: dict) -> dict:
        """Accept a new discovery as the baseline (after a planned change, such as a retired log source)."""
        try:
            base = self._need_data()
            prof = siem_profile.load_profile(base, profile_id)
            env = prof.setdefault("environment", {})
            old = env.get("inventory") or {}
            if inventory.get("platform") and old.get("platform") and inventory["platform"] != old["platform"]:
                raise ValueError("this discovery is from another platform")
            env["inventory"] = inventory
            env["built"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            siem_profile.save_profile(base, prof)
            return {"ok": True, "built": env["built"]}
        except Exception as exc:
            return _err(exc)

    def drift_report(self, profile_id: str) -> dict:
        try:
            h = driftmod.history(self._need_data(), profile_id)
            if not h:
                raise ValueError("no drift check yet for this environment")
            return self.save_text(f"drift-{profile_id}.md", driftmod.markdown(h[0]))
        except Exception as exc:
            return _err(exc)

    # ================================================================ read-only dashboard

    def _dash_gaps_path(self) -> Path:
        return self._need_data() / "dashboard" / "gaps.json"

    def _dash_keep_gaps(self, target_id: str, res: dict) -> None:
        """gap_analyze keeps its latest result (ids, names and hunt counts only) for the dashboard."""
        if self._data_dir is None:
            return
        try:
            p = self._dash_gaps_path()
            p.parent.mkdir(parents=True, exist_ok=True)
            gaps = [{"id": r["id"], "name": r["name"], "hunts": r["hunts"],
                     "d3fend": [m["name"] for m in r.get("d3fend") or []][:3]}
                    for r in res["rows"] if r["category"] == "gap"]
            gaps.sort(key=lambda g: -g["hunts"])
            p.write_text(json.dumps({"target_id": target_id, "at": datetime.now(timezone.utc).isoformat(),
                                     "gaps": gaps[:100], "total": len(gaps)}), encoding="utf-8")
        except Exception:
            pass

    def dashboard_snapshot(self, options: dict | None = None) -> dict:
        """The numbers on the dashboard page: coverage per platform and tactic, gaps, activity, data source health
        and coverage over time. Holds no query, log, indicator or credential."""
        o = options or {}
        base = self._need_data()
        store = self._card_store()
        cat = self._catalog()
        versions = [v for v in self._versions() if v.supported]
        v = self._target(o.get("target_id") or (versions[0].id if versions else ""))
        plats = []
        for x in versions:
            cov = store.coverage(x.id)
            plats.append({"label": x.label, "techniques": len(cov), "queries": sum(sum(c.values()) for c in cov.values())})
        plats = sorted((p for p in plats if p["techniques"]), key=lambda p: -p["techniques"])
        cov = set(store.coverage(v.id))
        totals, hunt = {}, {}
        for t in cat:
            for tac in t.get("tactics") or ["Other"]:
                totals[tac] = totals.get(tac, 0) + 1
                hunt[tac] = hunt.get(tac, 0) + (1 if t["id"] in cov else 0)
        order = [t for t in covhist.TACTIC_ORDER if t in totals] + sorted(t for t in totals if t not in covhist.TACTIC_ORDER)
        tactics = [{"tactic": t, "huntable": hunt[t], "total": totals[t]} for t in order]
        gaps_doc = {}
        try:
            gaps_doc = json.loads(self._dash_gaps_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        cases, _ = casemod.list_all(base)
        try:
            ss = schedmod.summary(base, datetime.now(timezone.utc) - timedelta(days=7))
        except Exception:
            ss = {"new_hits": 0, "enabled": 0}
        drift = driftmod.latest(base)
        try:
            hist = [{"month": m["month"], "huntable": m["covered"]} for m in covhist.history(base, v.id, cat)["months"]]
        except Exception:
            hist = []
        act = {"cases": len(cases), "campaigns": len(self.campaign_list().get("campaigns") or []),
               "playbook_runs": len(pbmod.runs(base, 10000))}
        try:
            act["malware_reports"] = len(self.malware_list(v.id, "", "all").get("reports") or [])
        except Exception:
            pass
        snap = {"title": str(o.get("title") or "Threat hunting dashboard")[:120], "org": str(o.get("org") or "")[:120],
                "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "platform_label": v.label,
                "totals": {"catalog": len(cat), "techniques_huntable": len(cov),
                           "coverage_pct": round(100 * len(cov) / len(cat)) if cat else 0,
                           "gaps": gaps_doc.get("total", "–") if gaps_doc.get("target_id") == v.id else "–",
                           "cases_open": sum(1 for c in cases if c["status"] == "open"),
                           "scheduled": ss.get("enabled", 0), "new_hits": ss.get("new_hits", 0),
                           "drift_alerts": sum(r["counts"]["stopped"] + r["counts"]["dropped"] + r["counts"]["field"] for r in drift)},
                "platforms": plats[:12], "tactics": tactics,
                "gaps": gaps_doc.get("gaps") or [] if gaps_doc.get("target_id") == v.id else [],
                "activity": act, "recent_cases": [{"name": c["name"], "status": c["status"], "updated": c["modified"]} for c in cases[:8]],
                "drift": drift, "history": hist}
        return snap

    def dashboard_html(self, options: dict | None = None) -> dict:
        try:
            return {"html": dashmod.render(self.dashboard_snapshot(options))}
        except Exception as exc:
            return _err(exc)

    def dashboard_save(self, options: dict | None = None) -> dict:
        """Save the dashboard as one HTML file to send (no script, no outside request)."""
        try:
            html = dashmod.render(self.dashboard_snapshot(options))
            return self.save_text("artemis-dashboard.html", html)
        except Exception as exc:
            return _err(exc)

    def dashboard_start(self, options: dict | None = None) -> dict:
        """Serve the dashboard on a private link (a random path). Local only unless options.lan is true; the
        numbers refresh on every page load. One link at a time."""
        try:
            self._need_data()
            o = dict(options or {})
            self.dashboard_stop()
            self._dash_server = dashmod.Server(lambda: dashmod.render(self.dashboard_snapshot(o)), bool(o.get("lan")))
            self._dash_options = o
            self._audit("dashboard_link", "LAN" if o.get("lan") else "this computer")
            return self.dashboard_info()
        except Exception as exc:
            return _err(exc)

    def dashboard_stop(self) -> dict:
        srv = getattr(self, "_dash_server", None)
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass
            self._dash_server = None
        return {"running": False}

    def dashboard_info(self) -> dict:
        srv = getattr(self, "_dash_server", None)
        if srv is None:
            return {"running": False}
        return {"running": True, "url": srv.url, "lan": srv.lan, "started": srv.started, "views": srv.hits}

    def dashboard_copy_link(self) -> dict:
        srv = getattr(self, "_dash_server", None)
        return {"url": srv.url} if srv else {"error": "the dashboard link is not running"}

    # ================================================================ offline (air-gapped) bundle

    def offline_info(self) -> dict:
        try:
            return {"parts": offmod.available(self._need_data())}
        except Exception as exc:
            return _err(exc)

    def offline_export(self, parts: list, passphrase: str = "", note: str = "") -> dict:
        """Pack synced content (Sigma, YARA Forge, Intel feed, malware reports, threat actors) into one .zip for a
        machine with no internet. Never holds a key, token or password."""
        try:
            from artemis import __version__ as ver
        except Exception:
            ver = ""
        try:
            data = offmod.build(self._need_data(), parts or [], passphrase or "", note or "", str(ver))
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            out = self._save_bytes(f"artemis-offline-{stamp}.zip", data)
            if out.get("path"):
                out["bytes"] = len(data)
                self._audit("offline_export", ", ".join(parts or []), f"{len(data)} bytes")
            return out
        except Exception as exc:
            return _err(exc)

    def offline_open(self, passphrase: str = "") -> dict:
        """Choose a bundle and verify it (every SHA-256, and the signature with a passphrase). Nothing is written."""
        try:
            path = self._ask("open")
            if not path:
                return {"cancelled": True}
            p = Path(path)
            if p.stat().st_size > offmod.MAX_BUNDLE:
                raise ValueError("the bundle is larger than 2 GB")
            data = p.read_bytes()
            info = offmod.open_bundle(data, passphrase or "")
            self._offline_pending = data
            return {**info, "name": p.name}
        except Exception as exc:
            self._offline_pending = None
            return _err(exc)

    def offline_apply(self, parts: list | None = None, passphrase: str = "") -> dict:
        try:
            if busy := self._import_busy():
                return busy
            data = getattr(self, "_offline_pending", None)
            if not data:
                raise ValueError("open a bundle first")
            res = offmod.apply(self._need_data(), data, parts or None, passphrase or "")
            self._offline_pending = None
            if set(res["applied"]) & {"sigma", "yara"}:
                res["payload"] = self._rebuild()[0]
            return res
        except Exception as exc:
            return _err(exc)


def _guarded(name: str, orig):
    need = _NEED.get(name, "analyst")
    settings = name in _SETTINGS

    @functools.wraps(orig)
    def call(self, *args, **kwargs):
        changes = not settings or any(a not in (None, "", {}, []) for a in args) or any(kwargs.values())
        if not changes:
            return orig(self, *args, **kwargs)
        try:
            user, role = self._me()
        except Exception:
            return orig(self, *args, **kwargs)
        target = ""
        if args and isinstance(args[0], str) and not any(w in name for w in _NO_TARGET):
            target = args[0][:200]
        if not auditmod.allowed(role, need):
            self._audit(name, target, f"refused: needs {need}", ok=False)
            return {"error": f"your role ({auditmod.ROLE_LABELS.get(role, role)}) can't do this: it needs "
                             f"{auditmod.ROLE_LABELS[need]} or higher. Ask an admin in Settings > Team."}
        res = orig(self, *args, **kwargs)
        if not (isinstance(res, dict) and (res.get("cancelled") or res.get("error"))):   # done: log it
            self._audit(name, target)
        return res
    return call
