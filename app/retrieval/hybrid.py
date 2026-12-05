"""Hand-written $rankFusion (Reciprocal Rank Fusion) pipeline. Phase 3.

Merges vector + keyword lists by rank, not score. Turn on scoreDetails while learning.
These are the standalone tool-shaped entry points: search_cves / search_techniques.
"""
from __future__ import annotations

from typing import Optional

from app.retrieval.types import RetrievedDoc


def hybrid_search(
    query: str,
    *,
    limit: int = 40,
    doc_type: Optional[str] = None,
    weights: Optional[dict] = None,
    score_details: bool = False,
) -> list[RetrievedDoc]:
    """Run the $rankFusion pipeline over vector + text sub-pipelines."""
    raise NotImplementedError("Phase 3: implement $rankFusion")


def search_cves(query: str, *, limit: int = 40, filters: Optional[dict] = None) -> list[RetrievedDoc]:
    """Tool-shaped CVE search (doc_type='cve'). Returns IDs + scores."""
    raise NotImplementedError("Phase 3: implement search_cves via hybrid_search")


def search_techniques(query: str, *, limit: int = 40) -> list[RetrievedDoc]:
    """Tool-shaped ATT&CK technique search (doc_type='technique')."""
    raise NotImplementedError("Phase 3: implement search_techniques via hybrid_search")
