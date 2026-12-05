"""Voyage rerank-2.5 cross-encoder over a hybrid shortlist. Phase 4."""
from __future__ import annotations

from typing import Optional

from app.config import RERANK_CANDIDATES, RERANK_TOP_K
from app.retrieval.types import RetrievedDoc


def search_and_rerank(
    query: str,
    *,
    k: int = RERANK_TOP_K,
    candidates: int = RERANK_CANDIDATES,
    doc_type: Optional[str] = None,
) -> list[RetrievedDoc]:
    """hybrid_search -> Voyage rerank -> top k, with rerank_score attached.

    If the top rerank score is below RERANK_NO_MATCH_THRESHOLD, the caller should
    answer "no matching CVE found" rather than guess.
    """
    raise NotImplementedError("Phase 4: implement hybrid + rerank-2.5")
