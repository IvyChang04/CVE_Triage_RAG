"""Retrieval layers: vector, keyword, hybrid ($rankFusion), rerank.

Keep these standalone with typed inputs/outputs -- they become agent tools later.
Return IDs and scores, not just text. Always filter on active: true.
"""
from app.retrieval.types import RetrievedDoc

__all__ = ["RetrievedDoc"]
