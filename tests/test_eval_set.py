"""Eval set integrity + aggregation (no network)."""
import re

from app.eval.run import _aggregate, load_eval

ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|T\d{4}(\.\d{3})?)$")


def test_eval_set_loads_and_is_wellformed():
    items = load_eval()
    assert len(items) >= 30  # the plan calls for 30-50 questions
    for it in items:
        assert it["question"].strip()
        assert it["expected_ids"] and all(ID_RE.match(x) for x in it["expected_ids"])
        assert it["type"] in {"exact", "fuzzy", "mixed", "cross-type", "negation"}


def test_eval_set_has_enough_negation_questions():
    items = load_eval()
    neg = [it for it in items if it["type"] == "negation"]
    assert len(neg) >= 5  # plan: 5-10 negation/constraint questions


def test_aggregate_computes_means_and_by_type():
    per_q = [
        {"type": "exact", "r5": 1.0, "r40": 1.0, "rr": 1.0, "latency": 0.1},
        {"type": "exact", "r5": 0.0, "r40": 1.0, "rr": 0.5, "latency": 0.3},
        {"type": "fuzzy", "r5": 1.0, "r40": 1.0, "rr": 1.0, "latency": 0.2},
    ]
    agg = _aggregate(per_q)
    assert agg["overall"]["recall@5"] == 2 / 3
    assert agg["overall"]["recall@40"] == 1.0
    assert agg["overall"]["p50_latency"] == 0.2
    assert agg["by_type"]["exact"]["recall@5"] == 0.5
    assert agg["by_type"]["fuzzy"]["n"] == 1
