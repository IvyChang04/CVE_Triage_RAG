"""Shared retrieval types."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class RetrievedDoc:
    """A single retrieval hit. Carries id + score so layers compose cleanly."""

    id: str
    doc_type: str  # "cve" | "technique"
    score: float
    embed_text: str
    # Full source doc fields for downstream rerank / generation / citation.
    source: Optional[dict] = None
    # Set by the reranker (Voyage rerank-2.5 relevance score) when applied.
    rerank_score: Optional[float] = None
