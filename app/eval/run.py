"""Evaluation runner. Phase 5.

Usage:
    python -m app.eval.run --setup all

Setups: vector | keyword | hybrid | hybrid_rerank | all
Metrics: recall@5, recall@40, MRR, p50 latency. Also break down by question type.
Write results to docs/eval_results.md.
"""
from __future__ import annotations

import argparse

SETUPS = ["vector", "keyword", "hybrid", "hybrid_rerank"]


def recall_at_k(ranked_ids: list[str], expected_ids: list[str], k: int) -> float:
    """1.0 if any expected id appears in the top k, else 0.0 (per-question)."""
    topk = ranked_ids[:k]
    return 1.0 if any(e in topk for e in expected_ids) else 0.0


def reciprocal_rank(ranked_ids: list[str], expected_ids: list[str]) -> float:
    for i, doc_id in enumerate(ranked_ids, start=1):
        if doc_id in expected_ids:
            return 1.0 / i
    return 0.0


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the retrieval eval.")
    parser.add_argument("--setup", default="all", choices=[*SETUPS, "all"])
    args = parser.parse_args()
    raise NotImplementedError("Phase 5: load eval_set.jsonl, run setups, print table")


if __name__ == "__main__":
    main()
