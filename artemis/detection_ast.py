"""Boolean detection AST rendered by every backend."""
from dataclasses import dataclass, replace

OPS = ("eq", "contains", "startswith", "endswith")


@dataclass(frozen=True)
class Cond:
    field: str
    op: str
    value: str
    negate: bool = False


@dataclass(frozen=True)
class And:
    children: tuple


@dataclass(frozen=True)
class Or:
    children: tuple


@dataclass(frozen=True)
class Not:
    child: object


def _norm(node, negated):
    if isinstance(node, Not):
        return _norm(node.child, not negated)
    if isinstance(node, Cond):
        return replace(node, negate=node.negate != negated) if negated else node
    if isinstance(node, (And, Or)):
        # De Morgan: negation swaps the connective.
        kind = node.__class__
        if negated:
            kind = Or if kind is And else And
        flat = []
        for child in node.children:
            n = _norm(child, negated)
            if isinstance(n, kind):
                flat.extend(n.children)
            else:
                flat.append(n)
        return flat[0] if len(flat) == 1 else kind(tuple(flat))
    raise TypeError(f"unknown AST node: {node!r}")


def normalize(node):
    """Remove every Not (De Morgan), flatten same-type nesting, unwrap singletons."""
    return _norm(node, False)


def count_leaves(node) -> int:
    if isinstance(node, Cond):
        return 1
    if isinstance(node, Not):
        return count_leaves(node.child)
    return sum(count_leaves(c) for c in node.children)


def ast_to_json(node) -> dict:
    if isinstance(node, Cond):
        return {"c": [node.field, node.op, node.value, node.negate]}
    if isinstance(node, And):
        return {"and": [ast_to_json(c) for c in node.children]}
    if isinstance(node, Or):
        return {"or": [ast_to_json(c) for c in node.children]}
    if isinstance(node, Not):
        return {"not": ast_to_json(node.child)}
    raise TypeError(f"unknown AST node: {node!r}")


def ast_from_json(d: dict):
    if "c" in d:
        field, op, value, negate = d["c"]
        return Cond(field, op, value, bool(negate))
    if "and" in d:
        return And(tuple(ast_from_json(c) for c in d["and"]))
    if "or" in d:
        return Or(tuple(ast_from_json(c) for c in d["or"]))
    if "not" in d:
        return Not(ast_from_json(d["not"]))
    raise ValueError(f"unknown AST JSON: {d!r}")
