"""Voyage rerank-2.5 cross-encoder over a hybrid shortlist. Phase 4.

The reranker reads [query][SEP][document] together, so it catches negation,
constraints, and what a doc is actually about -- reordering the hybrid top-N into
a precise top-k. It can't precompute, so it only runs on the shortlist.

Doc text sent to the reranker is truncated (rerank bills query x candidates +
doc tokens; on the unpaid Voyage tier a single call must stay under 10K tokens).
"""
from __future__ import annotations

import time
from typing import Optional

import voyageai

from app import config
from app.embed.voyage import _vo
from app.retrieval.hybrid import hybrid_search
from app.retrieval.types import RetrievedDoc

# Keep each candidate short so a full rerank call fits the unpaid-tier token cap
# (e.g. 40 candidates x ~150 tokens stays well under 10K tokens/request).
RERANK_DOC_CHARS = 600


def _rerank_text(doc: RetrievedDoc) -> str:
    """Text shown to the reranker. Unlike embed_text, this *includes* the
    identifier (cve_id / technique_id) so exact-ID queries can match -- embed_text
    omits IDs on purpose, which otherwise makes the reranker miss exact lookups."""
    src = doc.source or {}
    ident = src.get("cve_id") or src.get("technique_id") or doc.id
    return f"{ident}\n{(doc.embed_text or '')[:RERANK_DOC_CHARS]}"


def _rerank(query: str, documents: list[str], top_k: int, max_retries: int = 8):
    for attempt in range(max_retries):
        try:
            return _vo().rerank(query, documents, model=config.RERANK_MODEL, top_k=top_k)
        except Exception as exc:  # noqa: BLE001
            if "RateLimit" in type(exc).__name__ and attempt < max_retries - 1:
                time.sleep(30)
                continue
            raise


def search_and_rerank(
    query: str,
    *,
    k: int = config.RERANK_TOP_K,
    candidates: int = config.RERANK_CANDIDATES,
    doc_type: Optional[str] = None,
) -> list[RetrievedDoc]:
    """hybrid_search -> Voyage rerank -> top k, with rerank_score attached.

    If the top rerank score is below RERANK_NO_MATCH_THRESHOLD, the caller should
    answer "no matching CVE found" rather than guess (check hits[0].rerank_score).
    """
    docs = hybrid_search(query, limit=candidates, doc_type=doc_type)
    if not docs:
        return []

    texts = [_rerank_text(d) for d in docs]
    result = _rerank(query, texts, top_k=min(k, len(texts)))

    reranked = []
    for r in result.results:
        doc = docs[r.index]
        doc.rerank_score = r.relevance_score
        reranked.append(doc)
    return reranked
