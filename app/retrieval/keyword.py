"""$search (BM25) over the text_index. Phase 3.

Good at exact CVE IDs, product names, and rare terms (e.g. JNDI) where vectors
are weak. Returns IDs + scores; always filters on active: true.
"""
from __future__ import annotations

from typing import Optional

from app import config, db
from app.retrieval.types import RetrievedDoc

# Fields indexed in text_index (see the Atlas index definition).
SEARCH_PATHS = ["cve_id", "vendor", "product", "vulnerability_name", "description", "name"]


def _filter(doc_type: Optional[str], extra: Optional[dict] = None) -> dict:
    flt: dict = {"active": True}
    if doc_type:
        flt["doc_type"] = doc_type
    if extra:
        flt.update(extra)
    return flt


def search_stage(query: str) -> dict:
    """The $search stage: BM25 over all paths, with a boosted exact-ID phrase.

    The phrase clause on cve_id lifts an exact CVE-ID match to the top (the
    standard analyzer otherwise tokenizes IDs so every same-year CVE competes).
    It contributes nothing for non-ID queries. Shared with the hybrid pipeline.
    """
    return {
        "$search": {
            "index": config.TEXT_INDEX,
            "compound": {
                "should": [
                    {"text": {"query": query, "path": SEARCH_PATHS}},
                    {"phrase": {"query": query, "path": "cve_id",
                                "score": {"boost": {"value": 10}}}},
                ]
            },
        }
    }


def keyword_search(
    query: str,
    *,
    limit: int = 40,
    doc_type: Optional[str] = None,
    extra_filter: Optional[dict] = None,
) -> list[RetrievedDoc]:
    """Run $search over SEARCH_PATHS with a $match on active:true."""
    pipeline = [
        search_stage(query),
        {"$addFields": {"score": {"$meta": "searchScore"}}},
        {"$match": _filter(doc_type, extra_filter)},
        {"$limit": limit},
        {"$project": {"embedding": 0}},
    ]
    return [
        RetrievedDoc(
            id=doc["_id"],
            doc_type=doc.get("doc_type", ""),
            score=doc.get("score", 0.0),
            embed_text=doc.get("embed_text", ""),
            source=doc,
        )
        for doc in db.docs().aggregate(pipeline)
    ]
