"""Tests for the recall@k / MRR metric helpers (Phase 5 foundations)."""
from app.eval.run import recall_at_k, reciprocal_rank


def test_recall_at_k_hit_and_miss():
    ranked = ["A", "B", "C", "D", "E", "F"]
    assert recall_at_k(ranked, ["C"], 5) == 1.0
    assert recall_at_k(ranked, ["F"], 5) == 0.0
    assert recall_at_k(ranked, ["F"], 40) == 1.0


def test_reciprocal_rank():
    ranked = ["A", "B", "C"]
    assert reciprocal_rank(ranked, ["A"]) == 1.0
    assert reciprocal_rank(ranked, ["B"]) == 0.5
    assert reciprocal_rank(ranked, ["Z"]) == 0.0
