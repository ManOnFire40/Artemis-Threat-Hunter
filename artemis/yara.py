"""YARA support: a tokenizer-level rule splitter, ATT&CK mapper and the build-time bundle.

The splitter never uses regexes over raw text to find rule boundaries: it tokenizes first, so
comments, text strings, hex strings and regular expressions cannot fake a `rule` or a brace.
Everything here returns errors instead of raising."""
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path

import yaml

# ---------------------------------------------------------------- tokenizer

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_VAR = re.compile(r"[$#@!][A-Za-z0-9_]*\*?")
_NUM = re.compile(r"\d\w*(?:\.\d+)?")
_TWO = ("==", "!=", "<=", ">=", "<<", ">>", "..")


@dataclass
class _Tok:
    kind: str  # ident var str hex regex num punct
    val: str
    start: int
    end: int


def _skip_comment(text: str, i: int) -> int | None:
    """End index of a comment starting at i, -1 when unterminated, None when not a comment."""
    if text.startswith("//", i):
        j = text.find("\n", i)
        return len(text) if j < 0 else j
    if text.startswith("/*", i):
        j = text.find("*/", i + 2)
        return -1 if j < 0 else j + 2
    return None


def _tokenize(text: str) -> tuple[list[_Tok], tuple[int, str] | None]:
    toks: list[_Tok] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        end = _skip_comment(text, i)
        if end == -1:
            return toks, (i, "unterminated comment")
        if end is not None:
            i = end
            continue
        prev = toks[-1] if toks else None
        after_eq = prev is not None and prev.kind == "punct" and prev.val == "="
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\n":
                    return toks, (i, "unterminated string")
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                return toks, (i, "unterminated string")
            toks.append(_Tok("str", text[i + 1:j], i, j + 1))
            i = j + 1
        elif c == "{" and after_eq:  # a hex string, not a block
            j = i + 1
            while j < n and text[j] != "}":
                ce = _skip_comment(text, j)
                if ce == -1:
                    return toks, (i, "unterminated comment in hex string")
                j = ce if ce is not None else j + 1
            if j >= n:
                return toks, (i, "unterminated hex string")
            toks.append(_Tok("hex", text[i + 1:j], i, j + 1))
            i = j + 1
        elif c == "/" and (after_eq or (prev is not None and prev.kind == "ident" and prev.val == "matches")):
            j = i + 1
            while j < n and text[j] != "/":
                if text[j] == "\n":
                    return toks, (i, "unterminated regular expression")
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                return toks, (i, "unterminated regular expression")
            k = j + 1
            while k < n and text[k] in "is":
                k += 1
            toks.append(_Tok("regex", text[i + 1:j], i, k))
            i = k
        elif c in "$#@!" and not text.startswith("!=", i) and (m := _VAR.match(text, i)):
            toks.append(_Tok("var", m.group(), i, m.end()))
            i = m.end()
        elif m := _IDENT.match(text, i):
            toks.append(_Tok("ident", m.group(), i, m.end()))
            i = m.end()
        elif c.isdigit() and (m := _NUM.match(text, i)):
            toks.append(_Tok("num", m.group(), i, m.end()))
            i = m.end()
        elif text[i:i + 2] in _TWO:
            toks.append(_Tok("punct", text[i:i + 2], i, i + 2))
            i += 2
        else:
            toks.append(_Tok("punct", c, i, i + 1))
            i += 1
    return toks, None


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(1), m.group(1)), s)


# ---------------------------------------------------------------- parser


@dataclass
class _Parsed:
    name: str
    mods: list[str]
    tags: list[str]
    start: int
    end: int
    meta: list[tuple[str, object]] = field(default_factory=list)
    strings: list[tuple[str, str, str]] = field(default_factory=list)  # (id, kind, value)
    cond: list[_Tok] = field(default_factory=list)
    tokens: list[_Tok] = field(default_factory=list)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _parse_body(p: _Parsed, body: list[_Tok]) -> None:
    section, i = None, 0
    while i < len(body):
        t = body[i]
        if (t.kind == "ident" and t.val in ("meta", "strings", "condition")
                and i + 1 < len(body) and body[i + 1].val == ":" and body[i + 1].kind == "punct"):
            section = t.val
            i += 2
            continue
        if section == "meta":
            if (t.kind == "ident" and i + 2 < len(body) and body[i + 1].val == "="
                    and body[i + 1].kind == "punct"):
                v, neg, step = body[i + 2], False, 3
                if v.kind == "punct" and v.val == "-" and i + 3 < len(body):
                    v, neg, step = body[i + 3], True, 4
                if v.kind == "str" and not neg:
                    p.meta.append((t.val, _unescape(v.val)))
                elif v.kind == "num":
                    try:
                        num = int(v.val, 0)
                    except ValueError:
                        num = v.val
                    p.meta.append((t.val, -num if neg and isinstance(num, int) else num))
                elif v.kind == "ident" and v.val in ("true", "false") and not neg:
                    p.meta.append((t.val, v.val == "true"))
                i += step
                continue
        elif section == "strings":
            if (t.kind == "var" and t.val.startswith("$") and i + 2 < len(body)
                    and body[i + 1].val == "=" and body[i + 1].kind == "punct"
                    and body[i + 2].kind in ("str", "hex", "regex")):
                p.strings.append((t.val[1:], body[i + 2].kind, body[i + 2].val))
                i += 3
                continue
        elif section == "condition":
            p.cond.append(t)
        i += 1


def _parse(text: str) -> tuple[list[str], list[_Parsed], list[str]]:
    """(import modules, rules, errors)."""
    toks, terr = _tokenize(text)
    imports, rules, errors = [], [], []
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        if t.kind == "ident" and t.val == "import":
            if i + 1 < n and toks[i + 1].kind == "str":
                if toks[i + 1].val not in imports:
                    imports.append(toks[i + 1].val)
                i += 2
            else:
                errors.append(f"line {_line(text, t.start)}: malformed import")
                i += 1
        elif t.kind == "ident" and t.val == "include":
            errors.append(f"line {_line(text, t.start)}: include statements are unsupported")
            i += 2 if i + 1 < n and toks[i + 1].kind == "str" else 1
        elif t.kind == "ident" and t.val in ("private", "global", "rule"):
            start, mods = t.start, []
            while i < n and toks[i].kind == "ident" and toks[i].val in ("private", "global"):
                mods.append(toks[i].val)
                i += 1
            if not (i < n and toks[i].kind == "ident" and toks[i].val == "rule"
                    and i + 1 < n and toks[i + 1].kind == "ident"):
                errors.append(f"line {_line(text, t.start)}: malformed rule header")
                i += 1
                continue
            name = toks[i + 1].val
            i += 2
            tags = []
            if i < n and toks[i].val == ":" and toks[i].kind == "punct":
                i += 1
                while i < n and toks[i].kind == "ident":
                    tags.append(toks[i].val)
                    i += 1
            if not (i < n and toks[i].val == "{" and toks[i].kind == "punct"):
                errors.append(f"rule {name}: expected '{{' after rule header")
                continue
            depth, j = 0, i
            while j < n:
                if toks[j].kind == "punct" and toks[j].val == "{":
                    depth += 1
                elif toks[j].kind == "punct" and toks[j].val == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j >= n:
                errors.append(f"rule {name}: unterminated rule body")
                break
            p = _Parsed(name, mods, tags, start, toks[j].end, tokens=toks[i + 1:j])
            _parse_body(p, toks[i + 1:j])
            rules.append(p)
            i = j + 1
        else:
            errors.append(f"line {_line(text, t.start)}: unexpected '{t.val[:20]}' outside a rule")
            i += 1
    if terr:
        errors.append(f"line {_line(text, terr[0])}: {terr[1]}")
    return imports, rules, errors


# ---------------------------------------------------------------- model


@dataclass
class YaraRule:
    rule_id: str
    name: str
    text: str
    source: str
    author: str | None = None
    license: str | None = None
    reference: str | None = None
    tags: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    techniques: list = field(default_factory=list)
    mapping: str | None = None
    compiled_ok: bool | None = None
    depends_on: list = field(default_factory=list)  # names of rules whose text is bundled in `text`
    # `text` is self-contained (imports + dependency rules + this rule). For "copy all" / .yar export that must
    # de-duplicate shared dependencies, use the parts: `imports`, `deps_text` (one text per depends_on, same
    # order) and `own_text` (this rule alone).
    own_text: str = ""
    imports: list = field(default_factory=list)
    deps_text: list = field(default_factory=list)
    standalone: bool = True  # False when the condition references rules this file does not define
    unresolved: list = field(default_factory=list)


def _meta_dict(meta: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in meta:
        if k in out:
            cur = out[k]
            out[k] = (cur if isinstance(cur, list) else [cur]) + [v]
        else:
            out[k] = v
    return out


def _meta_get(meta: dict, *keys: str) -> str | None:
    low = {k.lower(): v for k, v in meta.items()}
    for k in keys:
        v = low.get(k)
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v)
        if v not in (None, ""):
            return str(v)
    return None


_COND_WORDS = {"and", "or", "not", "any", "all", "none", "of", "them", "in", "at", "for", "matches", "contains",
               "icontains", "startswith", "istartswith", "endswith", "iendswith", "iequals", "defined", "true",
               "false", "filesize", "entrypoint", "with"}


def _refs(p: _Parsed, names: list[str]) -> tuple[set[str], list[str]]:
    """Rule names a condition references, plus references that nothing in the file defines."""
    toks = p.cond
    loopvars: set[str] = set()
    for idx, t in enumerate(toks):
        if t.kind == "ident" and t.val == "for":
            j = idx + 1
            found = []
            while j < len(toks) and not (toks[j].kind == "punct" and toks[j].val == ":"):
                if toks[j].kind == "ident" and toks[j].val == "of":
                    found = []
                    break
                if toks[j].kind == "ident" and toks[j].val == "in":
                    break
                if toks[j].kind == "ident" and toks[j].val not in _COND_WORDS:
                    found.append(toks[j].val)
                j += 1
            loopvars.update(found)
    res: set[str] = set()
    unresolved: list[str] = []
    for idx, t in enumerate(toks):
        if t.kind != "ident" or t.val in _COND_WORDS or t.val in loopvars:
            continue
        prev = toks[idx - 1] if idx else None
        nxt = toks[idx + 1] if idx + 1 < len(toks) else None
        if prev is not None and prev.kind == "punct" and prev.val == ".":
            continue  # member of a module (math.entropy)
        if nxt is not None and nxt.kind == "punct" and nxt.val in (".", "(", "="):
            continue  # module, function call or local binding
        if (nxt is not None and nxt.kind == "punct" and nxt.val == "*" and nxt.start == t.end
                and prev is not None and prev.kind == "punct" and prev.val in ("(", ",")):
            hits = [n for n in names if n.startswith(t.val) and n != p.name]
            if hits:
                res.update(hits)
            else:
                unresolved.append(t.val + "*")
            continue
        if t.val == p.name:
            continue
        if t.val in names:
            res.add(t.val)
        elif t.val not in unresolved:
            unresolved.append(t.val)
    return res, unresolved


def parse_yara(text: str, source: str, default_license: str | None = None) -> tuple[list[YaraRule], list[str]]:
    """Split a .yar file into one self-contained YaraRule per rule. Errors are returned, never raised."""
    try:
        imports, parsed, errors = _parse(text)
    except Exception as e:  # defensive: a hostile file must not crash the build
        return [], [f"{source}: parse failure: {e}"]
    errors = [f"{source}: {e}" for e in errors]
    names = [p.name for p in parsed]
    by_name = {p.name: p for p in parsed}
    refs = {p.name: _refs(p, names) for p in parsed}
    globals_ = [p for p in parsed if "global" in p.mods]

    def closure(name: str) -> set[str]:
        out, todo = set(), [name]
        while todo:
            for n in refs[todo.pop()][0]:
                if n not in out:
                    out.add(n)
                    todo.append(n)
        return out

    closures = {g.name: closure(g.name) for g in globals_}
    rules = []
    for p in parsed:
        # A global rule constrains every rule of its file, so each non-global rule carries the globals.
        roots = [p] + ([g for g in globals_ if g.name != p.name and p.name not in closures[g.name]]
                                if "global" not in p.mods else [])
        deps: set[str] = set()
        unresolved: list[str] = []
        todo = list(roots)
        seen = {p.name}
        while todo:
            cur = todo.pop()
            if cur.name != p.name:
                deps.add(cur.name)
            r, u = refs[cur.name]
            unresolved += [x for x in u if x not in unresolved]
            for n in r:
                if n not in seen:
                    seen.add(n)
                    todo.append(by_name[n])
        deps.discard(p.name)
        dep_rules = [q for q in parsed if q.name in deps]
        used = {t.val for q in dep_rules + [p] for t in q.tokens if t.kind == "ident"}
        mods = [m for m in imports if m in used]
        header = [f'import "{m}"' for m in mods]
        own = text[p.start:p.end]
        dtexts = [text[q.start:q.end] for q in dep_rules]
        full = "\n".join(header) + ("\n" if header else "") + "\n\n".join(dtexts + [own]) + "\n"
        meta = _meta_dict(p.meta)
        rid = _meta_get(meta, "id", "uuid") or hashlib.sha1(full.encode("utf-8")).hexdigest()
        rules.append(YaraRule(
            rule_id=rid, name=p.name, text=full, source=source,
            author=_meta_get(meta, "author"),
            license=_meta_get(meta, "license") or default_license,
            reference=_meta_get(meta, "reference", "ref", "url"),
            tags=list(p.tags), meta=meta, depends_on=[q.name for q in dep_rules],
            own_text=own, imports=mods, deps_text=dtexts,
            standalone=not unresolved, unresolved=unresolved))
    return rules, errors


# ---------------------------------------------------------------- mapping

_ID_RE = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:[._]\d{3})?(?![A-Za-z0-9])", re.I)
_MITRE_KEYS = ("mitre", "mitre_att", "mitre_attack", "attack", "technique", "attack_id")


def _norm_id(s: str) -> str:
    return s.upper().replace("_", ".")


def _fit(tid: str, catalog_ids: set | None) -> str | None:
    if catalog_ids is None or tid in catalog_ids:
        return tid
    parent = tid.split(".")[0]
    return parent if parent != tid and parent in catalog_ids else None


def _dedupe(ids) -> list[str]:
    return list(dict.fromkeys(ids))


def _kw_pattern(kw: str) -> re.Pattern:
    """`stem*` matches any token starting with the stem; otherwise the whole token, optionally followed by
    digits (LockBit3). Tokens are runs of [a-z0-9]; "_" in a keyword matches any separator."""
    stem = kw.endswith("*")
    parts = [re.escape(p) for p in re.split(r"[^a-z0-9]+", kw.lower().rstrip("*")) if p]
    body = r"[^a-z0-9]*".join(parts)
    tail = r"[a-z0-9]*" if stem else r"[0-9]*(?![a-z0-9])"
    return re.compile(r"(?<![a-z0-9])" + body + tail)


def _haystacks(text: str) -> list[str]:
    camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)  # MimikatzDump -> Mimikatz_Dump
    return [text.lower(), camel.lower()]


def map_rule(rule: YaraRule, keyword_map: dict[str, list[str]], catalog_ids: set | None) -> None:
    """Set rule.techniques and rule.mapping. Explicit ATT&CK ids win over keywords."""
    found = []
    for k, v in rule.meta.items():
        if k.lower() in _MITRE_KEYS:
            for item in (v if isinstance(v, list) else [v]):
                found += [_norm_id(m) for m in _ID_RE.findall(str(item))]
    for tag in rule.tags:
        if re.fullmatch(r"T\d{4}(?:[._]\d{3})?", tag, re.I):
            found.append(_norm_id(tag))
    ids = _dedupe(f for f in (_fit(t, catalog_ids) for t in found) if f)
    if ids:
        rule.techniques, rule.mapping = ids, "ATT&CK id in rule"
        return
    # Name and tags are the strongest signal; the free-text description only counts when they say nothing.
    for text in (" ".join([rule.name, *rule.tags]), str(_meta_get(rule.meta, "description") or "")):
        hay = _haystacks(text)
        for kw in sorted(keyword_map, key=lambda k: (-len(k), k)):
            if any(_kw_pattern(kw).search(h) for h in hay):
                ids = _dedupe(f for f in (_fit(_norm_id(t), catalog_ids) for t in keyword_map[kw]) if f)
                if ids:
                    rule.techniques, rule.mapping = ids, f"keyword '{kw}'"
                    return
    rule.techniques, rule.mapping = [], None


def load_keyword_map(path: Path) -> dict[str, list[str]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return {str(k).lower(): [str(x) for x in (v if isinstance(v, list) else [v])] for k, v in data.items()}


def load_not_applicable(path: Path) -> dict[str, str]:
    """technique id -> reason; {} when the file is missing or unreadable."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return {str(k): str(v) for k, v in data.items()}
    except Exception:
        return {}


# ---------------------------------------------------------------- validation

_HEX_TOKEN = re.compile(r"\s*(?:\[[\s\d-]*\]|\(|\)|\||~?[0-9A-Fa-f?]{2})")


def _jump_problem(tok: str) -> str | None:
    inner = re.sub(r"\s+", "", tok[1:-1])
    m = re.fullmatch(r"(\d*)(-?)(\d*)", inner)
    if not m or not inner:
        return "malformed jump"
    lo, dash, hi = m.groups()
    if not dash:
        return None  # [n]
    if not lo and hi:
        return "jump with no lower bound"  # [-4]
    if lo and hi and int(lo) > int(hi):
        return "jump range is reversed"
    return None  # [n-m], [n-], [-]


def _hex_problem(raw: str) -> str | None:
    s = re.sub(r"//[^\n]*|/\*.*?\*/", " ", raw, flags=re.S)
    pos, depth, nbytes = 0, 0, 0
    last = None
    while True:
        m = _HEX_TOKEN.match(s, pos)
        if not m:
            break
        tok = m.group().strip()
        pos = m.end()
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
            if depth < 0:
                return "unbalanced parentheses"
        elif tok.startswith("["):
            if last is None:
                return "jump at the start of a hex string"
            prob = _jump_problem(tok)
            if prob:
                return prob
        elif tok != "|":
            nbytes += 1
        last = tok
    if s[pos:].strip():
        return f"unexpected '{s[pos:].strip()[:10]}'"
    if depth:
        return "unbalanced parentheses"
    if nbytes == 0:
        return "empty hex string"
    if last and last.startswith("["):
        return "jump at the end of a hex string"
    return None


def validate_structure(rule: YaraRule) -> str | None:
    """Offline sanity check; None when the rule looks well formed."""
    try:
        _, parsed, errors = _parse(rule.text)
    except Exception as e:
        return f"unparsable: {e}"
    if errors:
        return errors[0]
    if not parsed:
        return "no rule found"
    if rule.name not in {p.name for p in parsed}:
        return f"rule {rule.name} not found in text"
    for p in parsed:
        if not p.cond:
            return f"rule {p.name}: no condition"
        defined = {s[0] for s in p.strings}
        used_names, wild = set(), []
        for t in p.cond:
            if t.kind != "var":
                continue
            name = t.val[1:]
            if name == "":
                continue
            if name.endswith("*"):
                wild.append(name[:-1])
                if not any(d.startswith(name[:-1]) for d in defined):
                    return f"rule {p.name}: {t.val} matches no string"
            elif name not in defined:
                return f"rule {p.name}: undefined string ${name}"
            else:
                used_names.add(name)
        for sid, kind, val in p.strings:
            if kind == "hex":
                prob = _hex_problem(val)
                if prob:
                    return f"rule {p.name}: hex string ${sid}: {prob}"
        anonymous = any(t.kind == "var" and t.val == "$" for t in p.cond)
        covers_all = anonymous or any(t.kind == "ident" and t.val == "them" for t in p.cond)
        if not covers_all:
            for sid in defined:
                if sid and not sid.startswith("_") and sid not in used_names and not any(sid.startswith(w) for w in wild):
                    return f"rule {p.name}: unreferenced string ${sid}"
    return None


def compile_check(rules: list[YaraRule]) -> None:
    """Set compiled_ok using yara-python when importable; otherwise leave None."""
    try:
        import yara
    except Exception:
        return
    for r in rules:
        try:
            yara.compile(source=r.text)
            r.compiled_ok = True
        except Exception:
            r.compiled_ok = False


# ---------------------------------------------------------------- bundle


def build_yara_bundle(yar_files: list[Path], keyword_map_path, catalog_ids: set | None,
                      license_hint: str | None, source: str = "yara-forge") -> dict:
    kmap = load_keyword_map(keyword_map_path)
    rules: list[YaraRule] = []
    dropped: list[list[str]] = []
    for f in yar_files:
        f = Path(f)
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            dropped.append([f.name, f"unreadable: {e}"])
            continue
        got, errs = parse_yara(text, source, license_hint)
        dropped += [[f.name, e] for e in errs]
        rules += got
    compile_check(rules)
    kept, seen = [], set()
    for r in rules:
        reason = None
        if r.compiled_ok is False:
            reason = "does not compile"
        elif r.compiled_ok:
            reason = None  # yara-python accepted it; our offline check must not overrule the real compiler
        elif r.unresolved:
            reason = "references rules outside this file: " + ", ".join(r.unresolved)
        else:
            reason = validate_structure(r)
        if reason is None and r.rule_id in seen:
            reason = "duplicate rule id"
        if reason:
            dropped.append([r.name, reason])
            continue
        seen.add(r.rule_id)
        map_rule(r, kmap, catalog_ids)
        kept.append(r)
    kept.sort(key=lambda r: (r.name, r.rule_id))
    dropped.sort()
    return {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rule_count": len(kept), "mapped_count": sum(1 for r in kept if r.techniques),
            "rules": [asdict(r) for r in kept], "dropped": dropped}


def load_yara_bundle(path: Path) -> list[YaraRule]:
    """[] when the file is missing or corrupt."""
    path = Path(path)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        names = {f.name for f in fields(YaraRule)}
        return [YaraRule(**{k: v for k, v in d.items() if k in names}) for d in data["rules"]]
    except Exception:
        return []
