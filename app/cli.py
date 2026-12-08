"""Terminal RAG query tool.

Examples:
    python -m app.cli "Log4j JNDI remote code execution"      # full triage (LLM)
    python -m app.cli -r "OpenSSL bug that leaks memory"       # retrieve only (no LLM, cheaper)
    python -m app.cli -r --method vector "WannaCry SMB"        # one retrieval layer
    python -m app.cli -t technique "powershell from office"    # filter to techniques
    python -m app.cli -k 10 -c 60 "citrix netscaler"           # top-k / candidate count
"""
from __future__ import annotations

import argparse


def _print_hits(hits) -> None:
    if not hits:
        print("(no results)")
        return
    for i, h in enumerate(hits, 1):
        src = h.source or {}
        sev = src.get("severity") or ("technique" if h.doc_type == "technique" else "")
        name = src.get("vulnerability_name") or src.get("name") or ""
        score = h.rerank_score if h.rerank_score is not None else h.score
        print(f"{i:>2}. {score:6.3f}  {h.id:<18} {sev:<9} {name[:70]}")


def main() -> None:
    p = argparse.ArgumentParser(description="Query the CVE Triage RAG pipeline from the terminal.")
    p.add_argument("query", help="alert text, log snippet, or CVE ID")
    p.add_argument("-r", "--retrieve-only", action="store_true",
                   help="show ranked documents only; skip the LLM triage summary")
    p.add_argument("--method", choices=["vector", "keyword", "hybrid", "rerank"], default="rerank",
                   help="retrieval layer for --retrieve-only (default: rerank)")
    p.add_argument("-t", "--doc-type", choices=["cve", "technique"], default=None)
    p.add_argument("-k", "--top-k", type=int, default=5)
    p.add_argument("-c", "--candidates", type=int, default=40)
    args = p.parse_args()

    if args.retrieve_only:
        if args.method == "vector":
            from app.retrieval.vector import vector_search
            hits = vector_search(args.query, limit=args.top_k, doc_type=args.doc_type)
        elif args.method == "keyword":
            from app.retrieval.keyword import keyword_search
            hits = keyword_search(args.query, limit=args.top_k, doc_type=args.doc_type)
        elif args.method == "hybrid":
            from app.retrieval.hybrid import hybrid_search
            hits = hybrid_search(args.query, limit=args.top_k, doc_type=args.doc_type)
        else:  # rerank
            from app.retrieval.rerank import search_and_rerank
            hits = search_and_rerank(args.query, k=args.top_k, candidates=args.candidates,
                                     doc_type=args.doc_type)
        print(f"\nTop {len(hits)} via {args.method}:\n")
        _print_hits(hits)
        return

    # Full triage (retrieve -> rerank -> no-match gate -> cited LLM summary).
    from app.generate.answer import triage
    result = triage(args.query, k=args.top_k, candidates=args.candidates, doc_type=args.doc_type)
    if result["no_match"]:
        print(f"\nNo match (top score {result.get('top_score')}).")
        return
    print(f"\n{result['answer']}\n")
    print("Sources:")
    for s in result.get("sources", []):
        sev = s.get("severity") or s.get("doc_type")
        rs = s.get("rerank_score")
        print(f"  {s['id']:<18} {str(sev):<9} rerank={rs:.3f}  {s.get('name') or ''}")


if __name__ == "__main__":
    main()
