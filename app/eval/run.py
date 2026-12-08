"""Evaluation runner. Phase 5.

Usage:
    python -m app.eval.run --setup all

Setups: vector | keyword | hybrid | hybrid_rerank | all
Metrics: recall@5, recall@40, MRR, p50 latency. Also broken down by question type.
Writes a comparison table to docs/eval_results.md.

No doc_type filter is applied: every setup searches across both CVE and technique
docs, which is the realistic triage setting and lets cross-type questions match.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import time
from typing import Callable

SETUPS = ["vector", "keyword", "hybrid", "hybrid_rerank"]
EVAL_PATH = os.path.join(os.path.dirname(__file__), "eval_set.jsonl")
RESULTS_PATH = os.path.join("docs", "eval_results.md")
CANDIDATES = 40


def recall_at_k(ranked_ids: list[str], expected_ids: list[str], k: int) -> float:
    """1.0 if any expected id appears in the top k, else 0.0 (per-question)."""
    topk = ranked_ids[:k]
    return 1.0 if any(e in topk for e in expected_ids) else 0.0


def reciprocal_rank(ranked_ids: list[str], expected_ids: list[str]) -> float:
    for i, doc_id in enumerate(ranked_ids, start=1):
        if doc_id in expected_ids:
            return 1.0 / i
    return 0.0


def load_eval(path: str = EVAL_PATH) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _ranker(setup: str) -> Callable[[str], list[str]]:
    """Return a function query -> ranked list of ids (limit CANDIDATES)."""
    from app.retrieval.hybrid import hybrid_search
    from app.retrieval.keyword import keyword_search
    from app.retrieval.rerank import search_and_rerank
    from app.retrieval.vector import vector_search

    if setup == "vector":
        return lambda q: [d.id for d in vector_search(q, limit=CANDIDATES)]
    if setup == "keyword":
        return lambda q: [d.id for d in keyword_search(q, limit=CANDIDATES)]
    if setup == "hybrid":
        return lambda q: [d.id for d in hybrid_search(q, limit=CANDIDATES)]
    if setup == "hybrid_rerank":
        # Rerank all CANDIDATES so recall@40 is comparable to hybrid (same doc set,
        # reordered) while recall@5 / MRR reflect the rerank ordering.
        return lambda q: [d.id for d in search_and_rerank(q, k=CANDIDATES, candidates=CANDIDATES)]
    raise ValueError(setup)


def run_setup(setup: str, eval_set: list[dict]) -> dict:
    rank = _ranker(setup)
    per_q = []
    for item in eval_set:
        t0 = time.perf_counter()
        ranked = rank(item["question"])
        latency = time.perf_counter() - t0
        per_q.append({
            "type": item.get("type", "?"),
            "r5": recall_at_k(ranked, item["expected_ids"], 5),
            "r40": recall_at_k(ranked, item["expected_ids"], 40),
            "rr": reciprocal_rank(ranked, item["expected_ids"]),
            "latency": latency,
        })
    return _aggregate(per_q)


def _aggregate(per_q: list[dict]) -> dict:
    n = len(per_q)
    overall = {
        "n": n,
        "recall@5": sum(q["r5"] for q in per_q) / n,
        "recall@40": sum(q["r40"] for q in per_q) / n,
        "mrr": sum(q["rr"] for q in per_q) / n,
        "p50_latency": statistics.median(q["latency"] for q in per_q),
    }
    by_type: dict[str, dict] = {}
    types = sorted({q["type"] for q in per_q})
    for t in types:
        rows = [q for q in per_q if q["type"] == t]
        by_type[t] = {
            "n": len(rows),
            "recall@5": sum(q["r5"] for q in rows) / len(rows),
            "mrr": sum(q["rr"] for q in rows) / len(rows),
        }
    return {"overall": overall, "by_type": by_type}


def _fmt(x: float) -> str:
    return f"{x:.3f}"


def write_results(results: dict[str, dict], eval_set: list[dict]) -> str:
    n = len(eval_set)
    lines = ["# Retrieval Eval Results", ""]
    lines.append(f"Eval set: {n} questions. `python -m app.eval.run --setup all`.")
    lines.append("")
    lines.append("## Overall")
    lines.append("")
    lines.append("| Setup | Recall@5 | Recall@40 | MRR | p50 latency (s) |")
    lines.append("| --- | --- | --- | --- | --- |")
    labels = {"vector": "Vector only", "keyword": "Keyword only",
              "hybrid": "Hybrid (RRF)", "hybrid_rerank": "Hybrid + rerank (40 cand.)"}
    for setup in SETUPS:
        if setup not in results:
            continue
        o = results[setup]["overall"]
        lines.append(
            f"| {labels[setup]} | {_fmt(o['recall@5'])} | {_fmt(o['recall@40'])} | "
            f"{_fmt(o['mrr'])} | {o['p50_latency']:.2f} |"
        )
    lines.append("")
    lines.append("## Recall@5 by question type")
    lines.append("")
    all_types = sorted({item.get("type", "?") for item in eval_set})
    header = "| Type | n | " + " | ".join(labels[s] for s in SETUPS if s in results) + " |"
    lines.append(header)
    lines.append("| " + " | ".join(["---"] * (2 + sum(1 for s in SETUPS if s in results))) + " |")
    for t in all_types:
        count = next((results[s]["by_type"][t]["n"] for s in results if t in results[s]["by_type"]), 0)
        cells = [f"{results[s]['by_type'][t]['recall@5']:.3f}" for s in SETUPS if s in results]
        lines.append(f"| {t} | {count} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- All setups search across both CVE and ATT&CK technique documents "
                 "(no `doc_type` filter) -- the realistic triage setting.")
    lines.append("- Hybrid + rerank reranks all 40 hybrid candidates, so its recall@40 "
                 "equals hybrid's; the gains are in recall@5 and MRR (ordering within the shortlist).")
    lines.append("- **Latency caveat:** p50 latency reflects the free Voyage tier's "
                 "~3 req/min throttle, not production speed. The rerank setup's large median is "
                 "almost entirely rate-limit backoff; the actual rerank call adds a few hundred ms. "
                 "With a paid Voyage key every setup is sub-second.")
    lines.append("- recall@k = share of questions whose correct doc is in the top k; "
                 "MRR = mean of 1/rank of the first correct doc.")
    lines.append("")
    text = "\n".join(lines) + "\n"
    os.makedirs(os.path.dirname(RESULTS_PATH), exist_ok=True)
    with open(RESULTS_PATH, "w", encoding="utf-8") as fh:
        fh.write(text)
    return text


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the retrieval eval.")
    parser.add_argument("--setup", default="all", choices=[*SETUPS, "all"])
    args = parser.parse_args()

    eval_set = load_eval()
    setups = SETUPS if args.setup == "all" else [args.setup]

    results = {}
    for setup in setups:
        print(f"Running setup: {setup} ({len(eval_set)} questions)...")
        results[setup] = run_setup(setup, eval_set)
        o = results[setup]["overall"]
        print(f"  recall@5={o['recall@5']:.3f} recall@40={o['recall@40']:.3f} "
              f"mrr={o['mrr']:.3f} p50={o['p50_latency']:.2f}s")

    text = write_results(results, eval_set)
    print("\n" + text)


if __name__ == "__main__":
    main()
