import json

from artemis.detection_ast import And, Cond, Not, Or, ast_from_json, ast_to_json


def test_ast_json_roundtrip():
    n = And((Cond("a", "eq", "1"), Not(Or((Cond("b", "contains", "x", True), Cond("c", "endswith", "y"))))))
    assert ast_from_json(json.loads(json.dumps(ast_to_json(n)))) == n


def test_ast_json_shapes():
    assert ast_to_json(Cond("a", "eq", "1", True)) == {"c": ["a", "eq", "1", True]}
    assert ast_to_json(And((Cond("a", "eq", "1"),))) == {"and": [{"c": ["a", "eq", "1", False]}]}
    assert ast_to_json(Not(Cond("a", "eq", "1"))) == {"not": {"c": ["a", "eq", "1", False]}}
