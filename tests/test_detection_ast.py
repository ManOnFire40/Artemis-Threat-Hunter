from artemis.detection_ast import Cond, And, Or, Not, normalize, count_leaves


def test_not_and_becomes_or_of_negated():
    a, b = Cond("f", "eq", "1"), Cond("g", "contains", "x")
    assert normalize(Not(And((a, b)))) == Or((Cond("f","eq","1",True), Cond("g","contains","x",True)))


def test_double_not_cancels():
    a = Cond("f", "eq", "1")
    assert normalize(Not(Not(a))) == a


def test_flatten_and_unwrap():
    a, b, c = (Cond(x, "eq", "1") for x in "abc")
    assert normalize(And((a, And((b, c))))) == And((a, b, c))
    assert normalize(Or((a,))) == a


def test_count_leaves():
    a, b, c = (Cond(x, "eq", "1") for x in "abc")
    assert count_leaves(And((a, Or((b, c))))) == 3
