"""$vectorSearch over the voyage-4 embedding. Phase 2.

Standalone + typed so it can become an agent tool later. Returns IDs + scores.
Always filters on active: true; optionally narrows to a single doc_type.
"""
from __future__ import annotations

from typing import Optional

from app import config, db
from app.embed.voyage import embed_query
from app.retrieval.types import RetrievedDoc


def _build_filter(doc_type: Optional[str]) -> dict:
    flt: dict = {"active": True}
    if doc_type:
        flt["doc_type"] = doc_type
    return flt


def vector_search(
    query: str,
    *,
    limit: int = 40,
    num_candidates: int = 200,
    doc_type: Optional[str] = None,
) -> list[RetrievedDoc]:
    """Embed the query (input_type='query') and run $vectorSearch with active:true.

    num_candidates is the ANN breadth before limiting; keep it comfortably larger
    than limit for recall (the guide uses 200 -> 40).
    """
    query_vector = embed_query(query)

    pipeline = [
        {
            "$vectorSearch": {
                "index": config.VECTOR_INDEX,
                "path": "embedding",
                "queryVector": query_vector,
                "numCandidates": num_candidates,
                "limit": limit,
                "filter": _build_filter(doc_type),
            }
        },
        {"$addFields": {"score": {"$meta": "vectorSearchScore"}}},
        {"$project": {"embedding": 0}},
    ]

    results = []
    for doc in db.docs().aggregate(pipeline):
        results.append(
            RetrievedDoc(
                id=doc["_id"],
                doc_type=doc.get("doc_type", ""),
                score=doc.get("score", 0.0),
                embed_text=doc.get("embed_text", ""),
                source=doc,
            )
        )
    return results
