"""$search (BM25) over cve_id, product, description, name. Phase 3."""
from __future__ import annotations

from typing import Optional

from app.retrieval.types import RetrievedDoc


def keyword_search(
    query: str,
    *,
    limit: int = 40,
    doc_type: Optional[str] = None,
) -> list[RetrievedDoc]:
    """Run $search with a $match on active:true."""
    raise NotImplementedError("Phase 3: implement $search (BM25)")
