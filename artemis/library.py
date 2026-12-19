"""Curated technique files and Sigma-style detection blocks."""
import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from artemis.detection_ast import And, Cond, Not, Or

OS_NAMES = ("linux", "macos")

LEVELS = ("informational", "low", "medium", "high", "critical")
SERVICES = ("security", "system")
MODIFIERS = {"contains": "contains", "startswith": "startswith", "endswith": "endswith"}


@dataclass
class Detection:
    title: str
    description: str
    false_positives: str
    event: str
    ast: object
    source: str = "curated"
    sigma_id: str | None = None
    author: str | None = None
    level: str | None = None
    status: str | None = None
    raw_queries: dict[str, str] | None = None
    hunt_id: str | None = None
    created: str | None = None
    modified: str | None = None
    rule_id: str | None = None
    service: str | None = None  # winlog only: the Windows log (security / system); None means security
    os: str | None = None  # "linux" or "macos" for a hunt on those endpoints; None means Windows


@dataclass
class Technique:
    id: str
    name: str
    tactic: str
    detections: list[Detection]


def _wrap(kind, nodes):
    nodes = tuple(nodes)
    return nodes[0] if len(nodes) == 1 else kind(nodes)


def _check_scalar(v):
    if v is None or isinstance(v, bool):
        raise ValueError("null/boolean value unsupported")
    if isinstance(v, (int, float)):
        raise ValueError("unquoted number value; quote it in YAML")
    if str(v) == "":
        raise ValueError("empty value")
    return str(v)


def _field_node(key, value):
    field, *mods = key.split("|")
    op, all_ = "eq", False
    for m in mods:
        if m == "all":
            all_ = True
        elif m in MODIFIERS:
            op = MODIFIERS[m]
        else:
            raise ValueError(f"unsupported modifier {m}")
    if isinstance(value, list):
        conds = [Cond(field, op, _check_scalar(v)) for v in value]
        if not conds:
            raise ValueError(f"empty value list for {key}")
        return _wrap(And if all_ else Or, conds)
    return Cond(field, op, _check_scalar(value))


def _selection_node(name, sel):
    if isinstance(sel, dict):
        if not sel:
            raise ValueError(f"empty selection {name}")
        return _wrap(And, [_field_node(k, v) for k, v in sel.items()])
    if isinstance(sel, list) and sel and all(isinstance(s, dict) for s in sel):
        return _wrap(Or, [_selection_node(name, s) for s in sel])
    raise ValueError(f"unsupported selection {name}")


_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class _Parser:
    def __init__(self, condition, selections):
        self.toks = _TOKEN.findall(condition)
        self.pos = 0
        self.sels = selections

    def peek(self):
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self):
        node = self.or_expr()
        if self.peek() is not None:
            raise ValueError(f"unexpected token {self.peek()!r} in condition")
        return node

    def or_expr(self):
        nodes = [self.and_expr()]
        while self.peek() == "or":
            self.take()
            nodes.append(self.and_expr())
        return _wrap(Or, nodes)

    def and_expr(self):
        nodes = [self.not_expr()]
        while self.peek() == "and":
            self.take()
            nodes.append(self.not_expr())
        return _wrap(And, nodes)

    def not_expr(self):
        if self.peek() == "not":
            self.take()
            return Not(self.not_expr())
        return self.atom()

    def atom(self):
        tok = self.take()
        if tok == "(":
            node = self.or_expr()
            if self.take() != ")":
                raise ValueError("expected ')' in condition")
            return node
        if tok in ("1", "all") and self.peek() == "of":
            self.take()
            pattern = self.take()
            names = list(self.sels) if pattern == "them" else [n for n in self.sels if fnmatch.fnmatchcase(n, pattern)]
            if not names:
                raise ValueError(f"no selections match {pattern!r}")
            return _wrap(Or if tok == "1" else And, [self.sels[n] for n in names])
        if tok in self.sels:
            return self.sels[tok]
        raise ValueError(f"unknown selection {tok!r} in condition")


def parse_detection_block(block: dict):
    if "condition" not in block:
        raise ValueError("detection has no condition")
    sels = {n: _selection_node(n, s) for n, s in block.items() if n != "condition"}
    return _Parser(str(block["condition"]), sels).parse()


def _fields(node):
    if isinstance(node, Cond):
        yield node.field
    elif isinstance(node, Not):
        yield from _fields(node.child)
    else:
        for c in node.children:
            yield from _fields(c)


def _parse_technique(path: Path, vocabulary, event_kinds) -> Technique:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("not a mapping")
    if data.get("id") != path.stem:
        raise ValueError(f"id {data.get('id')!r} does not match filename")
    for key in ("name", "tactic", "detections"):
        if not data.get(key):
            raise ValueError(f"missing {key}" if key != "detections" else "no detections")
    detections = []
    for i, d in enumerate(data["detections"], 1):
        for key in ("title", "false_positives", "event"):
            if not d.get(key):
                raise ValueError(f"detection {i}: missing {key}")
        if event_kinds is not None and d["event"] not in event_kinds:
            raise ValueError(f"detection {i}: unknown event {d['event']!r}")
        if "source" in d and d["source"] not in ("curated", "auto"):
            raise ValueError(f"detection {i}: source must be 'curated' or 'auto', got {d['source']!r}")
        if d.get("level") is not None and d["level"] not in LEVELS:
            raise ValueError(f"detection {i}: level must be one of {', '.join(LEVELS)}, got {d['level']!r}")
        if d.get("service") is not None:
            if d["event"] != "winlog":
                raise ValueError(f"detection {i}: service applies only to winlog detections")
            if d["service"] not in SERVICES:
                raise ValueError(f"detection {i}: service must be one of {', '.join(SERVICES)}, "
                                 f"got {d['service']!r}")
        if d.get("os") is not None and d["os"] not in OS_NAMES:
            raise ValueError(f"detection {i}: os must be one of {', '.join(OS_NAMES)}, got {d['os']!r}")
        if not isinstance(d.get("detection"), dict):
            raise ValueError(f"detection {i}: missing detection block")
        ast = parse_detection_block(d["detection"])
        for f in sorted(set(_fields(ast))):
            if f not in vocabulary:
                raise ValueError(f"detection {i}: unknown field {f!r}")
        detections.append(Detection(
            title=d["title"], description=d.get("description", ""),
            false_positives=d["false_positives"], event=d["event"], ast=ast,
            source=d.get("source", "curated"), sigma_id=d.get("sigma_id"), level=d.get("level"),
            service=d.get("service"), os=d.get("os")))
    return Technique(id=data["id"], name=data["name"], tactic=data["tactic"], detections=detections)


def load_techniques(dirs: list[Path], vocabulary: set[str],
                    event_kinds: set[str] | None = None) -> tuple[list[Technique], list[str]]:
    """Load techniques; later dirs override earlier ones by id. Bad files are reported, not raised."""
    by_id: dict[str, Technique] = {}
    errors: list[str] = []
    for d in dirs:
        for path in sorted(Path(d).glob("*.yaml")):
            try:
                tech = _parse_technique(path, vocabulary, event_kinds)
            except Exception as e:  # any bad file is skipped and reported
                errors.append(f"{path.name}: {e}")
                continue
            by_id[tech.id] = tech
    return list(by_id.values()), errors
