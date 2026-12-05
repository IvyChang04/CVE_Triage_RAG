"""Voyage embedding batching + the compare/embed/write flow.

Phase 2. See KICKOFF_GUIDE.md "Embedding pipeline".
"""
from __future__ import annotations

from typing import Iterable

from app.config import EMBED_BATCH_SIZE, EMBED_MODEL


def embed_documents(texts: list[str]) -> list[list[float]]:
    """Embed record texts with input_type='document', batched.

    TODO(Phase 2): call voyageai.Client().embed(batch, model=EMBED_MODEL,
    input_type="document") over EMBED_BATCH_SIZE-sized chunks; return vectors in order.
    """
    raise NotImplementedError("Phase 2: implement Voyage document embedding")


def embed_query(text: str) -> list[float]:
    """Embed a user query with input_type='query' (same model as documents)."""
    raise NotImplementedError("Phase 2: implement Voyage query embedding")


def sync_embeddings(incoming_docs: Iterable[dict]) -> dict:
    """Compare stored hashes, embed only what changed, bulk upsert.

    Returns counts, e.g. {"total": 40, "re_embedded": 3}. Docs that weren't
    re-embedded must NOT carry an 'embedding' key so their stored vector stays.
    """
    raise NotImplementedError("Phase 2: implement compare/embed/write flow")


def _chunks(items: list, size: int = EMBED_BATCH_SIZE):
    for i in range(0, len(items), size):
        yield items[i : i + size]
