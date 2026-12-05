"""Hand-written $rankFusion (Reciprocal Rank Fusion) pipeline. Phase 3.

Merges vector + keyword lists by rank, not score (RRF: score += w / (60 + rank)).
A doc found by both lists beats one that's first in only one. Turn on
score_details while learning to see each side's contribution.

search_cves / search_techniques are the tool-shaped entry points: standalone,
typed, returning IDs + scores, ready to become agent tools later.
"""
from __future__ import annotations

from typing import Optional

from app import config, db
from app.embed.voyage import embed_query
from app.retrieval.keyword import _filter, search_stage
from app.retrieval.types import RetrievedDoc


def hybrid_search(
    query: str,
    *,
    limit: int = 40,
    num_candidates: int = 200,
    doc_type: Optional[str] = None,
    weights: Optional[dict] = None,
    extra_filter: Optional[dict] = None,
    score_details: bool = False,
) -> list[RetrievedDoc]:
    """Run $rankFusion over a $vectorSearch and a $search sub-pipeline."""
    query_vector = embed_query(query)
    weights = weights or {"vector": 1, "text": 1}
    flt = _filter(doc_type, extra_filter)

    rank_fusion = {
        "input": {
            "pipelines": {
                "vector": [
                    {
                        "$vectorSearch": {
                            "index": config.VECTOR_INDEX,
                            "path": "embedding",
                            "queryVector": query_vector,
                            "numCandidates": num_candidates,
                            "limit": limit,
                            "filter": flt,
                        }
                    }
                ],
                "text": [
                    search_stage(query),
                    {"$match": flt},
                    {"$limit": limit},
                ],
            }
        },
        "combination": {"weights": weights},
        "scoreDetails": score_details,
    }

    pipeline: list[dict] = [
        {"$rankFusion": rank_fusion},
        {"$addFields": {"score": {"$meta": "score"}}},
    ]
    if score_details:
        pipeline.append({"$addFields": {"score_details": {"$meta": "scoreDetails"}}})
    pipeline.append({"$project": {"embedding": 0}})
    pipeline.append({"$limit": limit})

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


def search_cves(
    query: str, *, limit: int = 40, filters: Optional[dict] = None
) -> list[RetrievedDoc]:
    """Tool-shaped CVE search (doc_type='cve'). `filters` adds metadata equality
    constraints (e.g. {'severity': 'CRITICAL'}). Returns IDs + scores."""
    return hybrid_search(query, limit=limit, doc_type="cve", extra_filter=filters)


def search_techniques(query: str, *, limit: int = 40) -> list[RetrievedDoc]:
    """Tool-shaped ATT&CK technique search (doc_type='technique')."""
    return hybrid_search(query, limit=limit, doc_type="technique")
