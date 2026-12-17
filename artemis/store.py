"""Compile every card once; serve them lazily and count coverage per target. Also holds the rules library
(every YARA and Sigma rule Artemis knows), indexed once per build so list_rules stays fast."""
import copy
import re
from dataclasses import fields as dc_fields

from artemis.compiler import compile_card
from artemis.library import Technique
from artemis.sigma_rules import SigmaRule, sigma_empty_reason
from artemis.versions import VersionSpec
from artemis.yara import YaraRule

_YARA_ORDER = {"mine": 0, "curated": 1, "yara-forge": 2}
_SIGMA_ORDER = {"mine": 0, "sigmahq": 1, "generated": 2}
_ORDER = {"yara": _YARA_ORDER, "sigma": _SIGMA_ORDER}
_LEVEL_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
_YARA_KEYS = ("rule_id", "name", "text", "source", "author", "license", "reference", "mapping", "compiled_ok",
              "techniques", "depends_on", "imports", "deps_text", "own_text", "standalone", "unresolved")
_SIGMA_KEYS = tuple(f.name for f in dc_fields(SigmaRule))
# Which Sigma rule a compiled detection stands for: SigmaHQ (auto), generated (curated), mine (own rule or hunt).
_DET_SIGMA_SOURCE = {"auto": "sigmahq", "curated": "generated", "mine": "mine"}

KINDS = ("yara", "sigma")
SORTS = ("name", "technique", "source", "level", "modified")
MAX_LIMIT = 1000
MINE_SIGMA_NOTE = 'From your Sigma rule "{}"'
NO_WINDOWS_SIGMA = "No Windows Sigma rule — Linux, macOS and cloud rules come with later phases"
NO_SIGMA = "No Sigma rules yet"
NO_CONVERSION = "no query conversion"


def sigma_empty_text(technique: dict, not_applicable: dict[str, str]) -> str:
    """The empty-state line for a technique with no Sigma rule (spec §2.2)."""
    reason = sigma_empty_reason(technique, not_applicable)
    if reason:
        return f"Sigma doesn't apply: {reason}"
    platforms = technique.get("platforms") or []
    if platforms and "Windows" not in platforms:  # no platforms listed = Windows (curated / fallback)
        return NO_WINDOWS_SIGMA
    return NO_SIGMA


def sigma_summary(sigma_rows: list[dict], catalog: list[dict], not_applicable: dict[str, str]):
    """({technique: number of Sigma rules}, {technique: empty-state text}) from library rows, so the desktop
    payload and an exported page (which may embed fewer rules) count the same way."""
    cov: dict[str, int] = {}
    for r in sigma_rows:
        for tid in r.get("resolved_techniques") or r.get("techniques") or []:
            cov[tid] = cov.get(tid, 0) + 1
    empty = {t["id"]: sigma_empty_text(t, not_applicable) for t in catalog if t["id"] not in cov}
    return dict(sorted(cov.items())), empty


def rule_sources(rows: list[dict]) -> dict[str, dict[str, int]]:
    """{technique: {source: number of rules}} from library rows (catalog-resolved ids first), counted the way
    sigma_summary counts, so the per-source numbers always add up to the technique's rule count."""
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        for tid in r.get("resolved_techniques") or r.get("techniques") or []:
            per = out.setdefault(tid, {})
            per[r["source"]] = per.get(r["source"], 0) + 1
    return dict(sorted(out.items()))


def yara_sources(per_technique: dict[str, list[dict]]) -> dict[str, dict[str, int]]:
    """{technique: {source: number of rules}} from {technique: [YARA rule]} (CardStore.yara or export_yara)."""
    out = {}
    for tid, rules in sorted(per_technique.items()):
        per: dict[str, int] = {}
        for r in rules:
            per[r["source"]] = per.get(r["source"], 0) + 1
        if per:
            out[tid] = per
    return out


def rules_counts(rows: dict[str, list[dict]]) -> dict[str, dict[str, int]]:
    out = {}
    for kind in KINDS:
        per: dict[str, int] = {}
        for r in rows.get(kind) or []:
            per[r["source"]] = per.get(r["source"], 0) + 1
        out[kind] = dict(sorted(per.items(), key=lambda kv: (_ORDER[kind].get(kv[0], 9), kv[0])))
    return out


_DESC = re.compile(r"^description:[ \t]*(.*?)[ \t]*$", re.M)


def _sigma_description(text: str) -> str | None:
    """First line of a Sigma rule's description without a YAML parse (thousands of rules per build)."""
    m = _DESC.search(text or "")
    if not m:
        return None
    v = m.group(1)
    if v[:1] in ("|", ">"):  # block scalar: the first non-blank line after it
        for line in text[m.end():].splitlines():
            if line.strip():
                return line.strip() if line[:1] in (" ", "\t") else None
        return None
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1].replace("''", "'") if v[0] == "'" else v[1:-1]
    return v.strip() or None


def _first_line(v) -> str | None:
    if not isinstance(v, str):
        return None
    for line in v.splitlines():
        if line.strip():
            return line.strip()
    return None


class CardStore:
    def __init__(self, techniques: list[Technique], versions: list[VersionSpec],
                 yara_rules: list[YaraRule] | None = None, sigma_rules: list[SigmaRule] | None = None,
                 catalog: list[dict] | None = None):
        self._versions = list(versions)
        self.catalog_ids: set[str] | None = None  # set by build_payload when a real ATT&CK catalog is loaded
        self.names = {c["id"]: c.get("name") or c["id"] for c in catalog or []}  # technique id -> name
        self._yara: dict[str, list[dict]] = {}
        yara_sorted = sorted(yara_rules or [], key=lambda r: (_YARA_ORDER.get(r.source, 9), r.name, r.rule_id))
        for r in yara_sorted:
            d = {k: getattr(r, k) for k in _YARA_KEYS}
            for tid in r.techniques:
                self._yara.setdefault(tid, []).append(d)
        conv: dict[tuple[str, str], dict[str, dict]] = {}
        self._cards: dict[str, dict[str, list[dict]]] = {}
        for v in self._versions:
            per: dict[str, list[dict]] = {}
            if v.supported:
                for t in techniques:
                    cards = []
                    for d in t.detections:
                        c = compile_card(d, t.id, v)
                        if c is None:
                            continue
                        cd = c.to_dict()
                        rid = getattr(d, "rule_id", None)
                        cd["rule_id"], cd["note"] = rid, None
                        cd["event"] = getattr(d, "event", None)  # the event kind it reads (hypothesis data sources)
                        if d.source == "mine" and rid and getattr(d, "hunt_id", None) is None:
                            cd["note"], cd["mode"] = MINE_SIGMA_NOTE.format(d.title), "sigma"
                        if rid and d.source in _DET_SIGMA_SOURCE and getattr(d, "raw_queries", None) is None:
                            conv.setdefault((_DET_SIGMA_SOURCE[d.source], rid), {}).setdefault(
                                v.id, {"ok": c.query is not None, "reason": c.unavailable_reason})
                        cards.append(cd)
                    if cards:
                        per[t.id] = cards
            self._cards[v.id] = per
        self._tactics = self._tactic_map(techniques, catalog)
        self._build_sigma(sigma_rules or [], conv)
        self._build_library(yara_sorted)

    # ------------------------------------------------------------ cards / YARA (unchanged shapes)

    def get_cards(self, target_id: str, technique_id: str) -> list[dict]:
        return self._cards.get(target_id, {}).get(technique_id, [])

    def target_cards(self, target_id: str) -> list[dict]:
        """Every card of one target that has a query, technique by technique (the vendor rule library's
        built-in rules)."""
        out = []
        for tid in sorted(self._cards.get(target_id, {})):
            out.extend(c for c in self._cards[target_id][tid] if c.get("query"))
        return out

    def yara(self, technique_id: str) -> list[dict]:
        """YARA rules mapped to a technique: the analyst's own first, then curated, then YARA Forge. Each dict
        has rule_id, name, text (self-contained), source, author, license, reference, mapping, compiled_ok and
        techniques, plus the parts (depends_on, imports, deps_text, own_text, standalone, unresolved)."""
        return [dict(d) for d in self._yara.get(technique_id, [])]

    def export_yara(self, include_forge: bool = False) -> dict[str, list[dict]]:
        """{technique_id: [rule]} for the API-less exported page: the fields a YARA card shows. YARA Forge
        rules (per-rule licences, large) only with include_forge; techniques left without a rule are dropped."""
        keys = ("rule_id", "name", "text", "source", "author", "license", "reference", "mapping",
                "compiled_ok", "techniques",
                # the Rules > YARA view's Copy all builds one ruleset: imports once, each helper rule once
                "own_text", "imports", "depends_on", "deps_text")
        out = {}
        for tid, rules in sorted(self._yara.items()):
            keep = [{k: d[k] for k in keys} for d in rules if include_forge or d["source"] != "yara-forge"]
            if keep:
                out[tid] = keep
        return out

    def yara_coverage(self) -> dict[str, int]:
        return {tid: len(rules) for tid, rules in sorted(self._yara.items())}

    def yara_sources(self) -> dict[str, dict[str, int]]:
        return yara_sources(self._yara)

    def coverage(self, target_id: str) -> dict[str, dict]:
        """{technique_id: {"curated": n, "auto": n[, "mine": n]}} counting cards that have a query; zero
        entries omitted. "mine" appears only when the analyst has a runnable hunt (or own Sigma rule that
        converts) for the technique."""
        out = {}
        for tid, cards in self._cards.get(target_id, {}).items():
            counts = {"curated": 0, "auto": 0, "mine": 0}
            for c in cards:
                if c["query"] is not None and c["source"] in counts:
                    counts[c["source"]] += 1
            if any(counts.values()):
                if not counts["mine"]:
                    del counts["mine"]
                out[tid] = counts
        return out

    def export_cards(self, curated_only: bool = False) -> dict[str, dict[str, list[dict]]]:
        out = {}
        for target, per in self._cards.items():
            sel = {}
            for tid, cards in per.items():
                keep = [c for c in cards if not curated_only or c["source"] in ("curated", "mine")]
                if keep:
                    sel[tid] = keep
            out[target] = sel
        return out

    # ------------------------------------------------------------ Sigma

    def technique_list(self) -> list[dict]:
        """[{id, name, tactics}] for every technique the store knows, sorted by id."""
        ids = set(self.names) | set(self._tactics)
        return [{"id": t, "name": self.names.get(t, t), "tactics": self._tactics.get(t, [])} for t in sorted(ids)]

    @staticmethod
    def _tactic_map(techniques, catalog) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for t in techniques:
            if t.tactic and t.tactic != "Imported":
                out.setdefault(t.id, [t.tactic])
        for c in catalog or []:
            tactics = [x for x in c.get("tactics") or [] if x and x != "Imported"]
            if tactics:
                out[c["id"]] = tactics
        return out

    def _conversion(self, r: SigmaRule, conv) -> dict[str, dict]:
        got = conv.get((r.source, r.rule_id), {})
        out = {}
        for v in self._versions:
            if r.convert_error:
                out[v.id] = {"ok": False, "reason": f"{NO_CONVERSION}: {r.convert_error}"}
            elif not v.supported:
                out[v.id] = {"ok": False, "reason": v.unsupported_message}
            else:
                out[v.id] = dict(got.get(v.id) or {"ok": False, "reason": NO_CONVERSION})
        return out

    def _build_sigma(self, sigma_rules, conv) -> None:
        """One dict per (source, rule id): copies with the same text under different techniques are one rule."""
        self._sigma_list: list[dict] = []
        groups: dict[tuple[str, str], dict] = {}
        used_keys: set[str] = set()
        for r in sorted(sigma_rules, key=lambda r: (_SIGMA_ORDER.get(r.source, 9), r.title.lower(), r.rule_id)):
            g = groups.get((r.source, r.rule_id))
            if g is not None and g["text"] == r.text:
                for name in ("techniques", "resolved_techniques"):
                    g[name] += [t for t in getattr(r, name) or [] if t not in g[name]]
                g["mapping"] = {**r.mapping, **g["mapping"]}
                continue
            d = {k: copy.copy(getattr(r, k)) for k in _SIGMA_KEYS}
            d["resolved_techniques"] = list(r.resolved_techniques or [])
            d["conversion"] = self._conversion(r, conv)
            d["description"] = _sigma_description(r.text)
            d["key"] = self._unique_key(f"{r.source}:{r.rule_id}", used_keys)
            groups.setdefault((r.source, r.rule_id), d)
            self._sigma_list.append(d)
        self._sigma: dict[str, list[dict]] = {}
        for d in self._sigma_list:
            for tid in d["resolved_techniques"]:
                self._sigma.setdefault(tid, []).append(d)

    @staticmethod
    def _unique_key(key: str, used: set[str]) -> str:
        k, n = key, 2
        while k in used:
            k, n = f"{key}#{n}", n + 1
        used.add(k)
        return k

    def sigma(self, technique_id: str) -> list[dict]:
        """Sigma rules filed under a technique (catalog-resolved ids): mine, then SigmaHQ, then generated.
        Each dict holds the SigmaRule fields plus `key` (unique library key), `description` (first line) and
        `conversion` ({target id: {"ok": bool, "reason": str | None}} for every target)."""
        return copy.deepcopy(self._sigma.get(technique_id, []))

    def sigma_coverage(self) -> dict[str, int]:
        return {tid: len(rules) for tid, rules in sorted(self._sigma.items())}

    # ------------------------------------------------------------ rules library

    def _build_library(self, yara_sorted) -> None:
        yara_full: list[dict] = []
        groups: dict[tuple[str, str, str], dict] = {}
        used: set[str] = set()
        for r in yara_sorted:  # Ruling P1: same source, name and text under several techniques = one rule
            g = groups.get((r.source, r.name, r.text))
            if g is not None:
                g["techniques"] += [t for t in r.techniques if t not in g["techniques"]]
                continue
            d = {k: copy.copy(getattr(r, k)) for k in _YARA_KEYS}
            d["techniques"] = list(r.techniques)
            d["description"] = _first_line(r.meta.get("description")) if isinstance(r.meta, dict) else None
            d["modified"] = None
            d["key"] = self._unique_key(f"{r.source}:{r.rule_id}", used)
            groups[(r.source, r.name, r.text)] = d
            yara_full.append(d)
        self._full = {"yara": yara_full, "sigma": self._sigma_list}
        self._entries: dict[str, list[dict]] = {}
        self._by_key: dict[str, dict[str, dict]] = {k: {} for k in KINDS}
        self._by_rule_id: dict[str, dict[str, dict]] = {k: {} for k in KINDS}
        for kind, full in self._full.items():
            entries = []
            for d in full:
                entries.append(self._entry(kind, d))
                self._by_key[kind][d["key"]] = d
                self._by_rule_id[kind].setdefault(d["rule_id"], d)  # mine wins (sorted first)
            self._entries[kind] = entries
        self._sorted: dict[tuple[str, str], list[dict]] = {}

    def _entry(self, kind: str, d: dict) -> dict:
        sigma = kind == "sigma"
        name = d["title"] if sigma else d["name"]
        techs = d["resolved_techniques"] if sigma else d["techniques"]
        row = {"key": d["key"], "rule_id": d["rule_id"], "name": name, "source": d["source"],
               "techniques": list(d["techniques"]), "description": d["description"], "author": d["author"],
               "modified": d.get("modified")}
        if sigma:
            row.update(title=name, resolved_techniques=list(techs), level=d["level"], status=d["status"],
                       converts_on=[t for t, c in d["conversion"].items() if c["ok"]],
                       convert_error=d["convert_error"])
        else:
            row.update(level=None, status=None, compiled_ok=d["compiled_ok"])
        tactics = set()
        for t in techs:
            tactics.update(self._tactics.get(t) or self._tactics.get(t.split(".")[0]) or [])
        hay = "\n".join([name or "", d["rule_id"] or "", *d["techniques"], *techs, *(d.get("tags") or []),
                         d["author"] or "", d["text"] or ""]).lower()
        return {"row": row, "hay": hay, "techs": set(techs), "tactics": tactics,
                "converts": set(row.get("converts_on") or ()), "name_key": (name or "").lower()}

    def _ordered(self, kind: str, sort: str) -> list[dict]:
        got = self._sorted.get((kind, sort))
        if got is not None:
            return got
        rank = _ORDER[kind]
        base = sorted(self._entries[kind], key=lambda e: (e["name_key"], rank.get(e["row"]["source"], 9),
                                                          e["row"]["key"]))
        if sort == "technique":
            got = sorted(base, key=lambda e: min(e["techs"]) if e["techs"] else "￿")
        elif sort == "source":
            got = sorted(base, key=lambda e: rank.get(e["row"]["source"], 9))
        elif sort == "level":
            got = sorted(base, key=lambda e: _LEVEL_RANK.get(str(e["row"]["level"]).lower(), 5))
        elif sort == "modified":  # newest first; rules without a date last
            dated = sorted((e for e in base if e["row"]["modified"]), key=lambda e: e["row"]["modified"],
                           reverse=True)
            got = dated + [e for e in base if not e["row"]["modified"]]
        else:
            got = base
        self._sorted[(kind, sort)] = got
        return got

    @staticmethod
    def _check_filters(kind: str, filters) -> dict:
        if filters is None:
            return {}
        if not isinstance(filters, dict):
            raise ValueError("filters must be a mapping")
        out = {}
        for k, v in filters.items():
            if v is None or v == [] or v == "":
                continue  # an empty filter is no filter
            if k in ("source", "level", "status"):
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    raise ValueError(f"filter {k} must be a list of text values")
                out[k] = {x.lower() for x in v} if k != "source" else set(v)
            elif k in ("tactic", "technique"):
                if not isinstance(v, str):
                    raise ValueError(f"filter {k} must be text")
                out[k] = v.strip().upper() if k == "technique" else v.strip().lower()
            elif k == "converts_on":
                if not (isinstance(v, dict) and isinstance(v.get("target"), str)
                        and isinstance(v.get("value"), bool)):
                    raise ValueError('filter converts_on must be {"target": <target id>, "value": true|false}')
                out[k] = (v["target"], v["value"])
            elif k == "compiled":
                if v not in ("yes", "no", "unknown"):
                    raise ValueError("filter compiled must be yes, no or unknown")
                out[k] = {"yes": True, "no": False, "unknown": None}[v]
            else:
                raise ValueError(f"unknown filter {k!r}")
        if kind == "yara":  # Sigma-only filters do not apply to YARA, and the other way round
            for k in ("level", "status", "converts_on"):
                out.pop(k, None)
        else:
            out.pop("compiled", None)
        return out

    def list_rules(self, kind: str, query: str = "", filters: dict | None = None, sort: str = "name",
                   offset: int = 0, limit: int = 100) -> dict:
        """{"total": n, "items": [row]} for one page of the library. Raises ValueError on bad arguments.
        Rows: key, rule_id, name, source, techniques, description (first line), author, modified, level,
        status; Sigma rows add title, resolved_techniques, converts_on (target ids), convert_error; YARA rows
        add compiled_ok. Search is a case-insensitive substring over name/title, rule id, techniques, tags,
        author and rule text."""
        if kind not in KINDS:
            raise ValueError(f"kind must be one of {KINDS}")
        if sort not in SORTS:
            raise ValueError(f"sort must be one of {SORTS}")
        for name, val, lo in (("offset", offset, 0), ("limit", limit, 1)):
            if isinstance(val, bool) or not isinstance(val, int) or val < lo:
                raise ValueError(f"{name} must be an integer ≥ {lo}")
        if limit > MAX_LIMIT:
            raise ValueError(f"limit must be at most {MAX_LIMIT}")
        if query is None:
            query = ""
        if not isinstance(query, str):
            raise ValueError("query must be text")
        f = self._check_filters(kind, filters)
        q = query.strip().lower()
        sources, levels, statuses = f.get("source"), f.get("level"), f.get("status")
        tactic, tech, conv = f.get("tactic"), f.get("technique"), f.get("converts_on")
        compiled = f.get("compiled", ...)
        hits = []
        for e in self._ordered(kind, sort):
            row = e["row"]
            if sources is not None and row["source"] not in sources:
                continue
            if levels is not None and str(row["level"]).lower() not in levels:
                continue
            if statuses is not None and str(row["status"]).lower() not in statuses:
                continue
            if compiled is not ... and row.get("compiled_ok") is not compiled:
                continue
            if conv is not None and (conv[0] in e["converts"]) != conv[1]:
                continue
            if tactic is not None and tactic not in {t.lower() for t in e["tactics"]}:
                continue
            if tech is not None and not any(t == tech or t.startswith(tech + ".") for t in e["techs"]):
                continue
            if q and q not in e["hay"]:
                continue
            hits.append(row)
        page = hits[offset:offset + limit]
        return {"total": len(hits), "items": [{k: (list(v) if isinstance(v, list) else v) for k, v in r.items()}
                                              for r in page]}

    def get_rule(self, kind: str, rule_id: str) -> dict | None:
        """The full rule (text, and for Sigma the conversion map for every target) by library key or rule id
        (a rule id shared by several sources resolves mine, then SigmaHQ/curated, then the rest)."""
        if kind not in KINDS or not isinstance(rule_id, str):
            return None
        d = self._by_key[kind].get(rule_id) or self._by_rule_id[kind].get(rule_id)
        return copy.deepcopy(d) if d is not None else None

    def has_rule(self, kind: str, rule_id: str) -> bool:
        """True if get_rule(kind, rule_id) would find it (no copy made)."""
        return kind in KINDS and isinstance(rule_id, str) and (
            rule_id in self._by_key[kind] or rule_id in self._by_rule_id[kind])

    def library(self, kind: str) -> list[dict]:
        """Every full rule of one kind, in name order (for downloads and the exported page)."""
        return [copy.deepcopy(self._by_key[kind][e["row"]["key"]]) for e in self._ordered(kind, "name")]

    def rules_counts(self) -> dict[str, dict[str, int]]:
        return rules_counts(self._full)

    def export_rules(self, include_forge: bool = False, include_sigmahq: bool = False,
                     sigmahq_text: bool = False) -> dict[str, list[dict]]:
        """{"yara": [rule], "sigma": [rule]} for the exported page (no API there). Curated and mine YARA,
        generated and mine Sigma always; YARA Forge with include_forge; SigmaHQ metadata with include_sigmahq
        and its text only with sigmahq_text (otherwise text is None and text_included False)."""
        ykeys = ("key", "rule_id", "name", "text", "source", "author", "license", "reference", "mapping",
                 "compiled_ok", "techniques", "description",
                 # the page's .yar download hoists imports and includes each helper rule once (Ruling T8-R1)
                 "own_text", "imports", "depends_on", "deps_text")
        yara = [{k: d[k] for k in ykeys} for d in self.library("yara")
                if include_forge or d["source"] != "yara-forge"]
        sigma = []
        for d in self.library("sigma"):
            if d["source"] == "sigmahq" and not include_sigmahq:
                continue
            d["text_included"] = d["source"] != "sigmahq" or sigmahq_text
            if not d["text_included"]:
                d["text"] = None
            sigma.append(d)
        return {"yara": yara, "sigma": sigma}
