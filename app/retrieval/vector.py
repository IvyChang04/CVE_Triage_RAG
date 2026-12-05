"""$vectorSearch over the voyage-4 embedding. Phase 2."""
from __future__ import annotations

from typing import Optional

from app.retrieval.types import RetrievedDoc


def vector_search(
    query: str,
    *,
    limit: int = 40,
    num_candidates: int = 200,
    doc_type: Optional[str] = None,
) -> list[RetrievedDoc]:
    """Embed the query (input_type='query') and run $vectorSearch with active:true."""
    raise NotImplementedError("Phase 2: implement $vectorSearch")
