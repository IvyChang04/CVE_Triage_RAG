"""Voyage embedding batching + the compare/embed/write flow.

See KICKOFF_GUIDE.md "Embedding pipeline". Re-embed only when embed_hash changes.
input_type: "document" for records, "query" for user questions.
"""
from __future__ import annotations

import time
from functools import lru_cache
from typing import Iterable, Optional

import voyageai

from app import config, db
from app.embed.hashing import compute_hash
from app.embed.text import build_embed_text_from_doc

_client: Optional[voyageai.Client] = None


def _vo() -> voyageai.Client:
    global _client
    if _client is None:
        _client = voyageai.Client(api_key=config.VOYAGE_API_KEY or None)
    return _client


def _chunks(items: list, size: int = config.EMBED_BATCH_SIZE):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def _embed_batch(texts: list[str], *, input_type: str = "document", max_retries: int = 8):
    """Embed one batch, backing off on a rate-limit error (unpaid tiers)."""
    for attempt in range(max_retries):
        try:
            return _vo().embed(texts, model=config.EMBED_MODEL, input_type=input_type)
        except Exception as exc:  # noqa: BLE001
            if "RateLimit" in type(exc).__name__ and attempt < max_retries - 1:
                time.sleep(30)  # unpaid tier is ~3 req/min, 10K tokens/min
                continue
            raise


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)  # rough chars-per-token heuristic


def _token_chunks(items: list, *, max_tokens: int, max_count: int):
    """Greedily pack (id, text, hash) tuples into batches under a token budget,
    so long docs get small batches and no single request exceeds the budget."""
    batch: list = []
    tokens = 0
    for item in items:
        est = _estimate_tokens(item[1])
        if batch and (tokens + est > max_tokens or len(batch) >= max_count):
            yield batch
            batch, tokens = [], 0
        batch.append(item)
        tokens += est
    if batch:
        yield batch


def embed_documents(
    texts: list[str],
    *,
    batch_size: Optional[int] = None,
    interval: float = 0.0,
) -> list[list[float]]:
    """Embed record texts with input_type='document', batched.

    batch_size/interval let callers throttle for unpaid Voyage accounts
    (3 req/min, 10K tokens/min). Default (interval=0) runs at full speed.
    """
    batch_size = batch_size or config.EMBED_BATCH_SIZE
    out: list[list[float]] = []
    for i, batch in enumerate(_chunks(texts, batch_size)):
        if i and interval:
            time.sleep(interval)
        out.extend(_embed_batch(batch).embeddings)
    return out


@lru_cache(maxsize=512)
def embed_query(text: str) -> list[float]:
    """Embed a user query with input_type='query' (same model as documents).

    Backs off and retries on rate-limit errors so query-time calls (eval, API)
    don't crash on the unpaid tier. Cached so repeated identical queries (e.g. the
    eval running the same query across setups) embed only once.
    """
    return _embed_batch([text], input_type="query").embeddings[0]


def sync_embeddings(
    incoming_docs: Optional[Iterable[dict]] = None,
    *,
    cwe_names: Optional[dict] = None,
    limit: Optional[int] = None,
    batch_size: Optional[int] = None,
    max_batch_tokens: Optional[int] = None,
    target_tpm: Optional[int] = None,
    min_interval: float = 0.0,
    verbose: bool = True,
) -> dict:
    """Compare stored hashes, embed only what changed, bulk-upsert.

    Default (incoming_docs=None): process all active docs in the collection.
    Returns {"total": N, "re_embedded": M}. Docs whose hash is unchanged are not
    written, so their stored embedding stays put.

    Throttling (for unpaid Voyage accounts): set target_tpm to pace batches so
    tokens/minute stays under that budget (sleep sized from each batch's actual
    token count), and min_interval to keep requests/minute within the RPM cap.
    """
    from pymongo import UpdateOne

    coll = db.docs()
    if incoming_docs is None:
        docs = list(coll.find({"active": True}, {"embedding": 0}))
    else:
        docs = list(incoming_docs)
    if limit is not None:
        docs = docs[:limit]

    # 1-2. Build embed_text + hash; collect those whose hash differs or is missing.
    to_embed: list[tuple[str, str, str]] = []  # (_id, text, hash)
    for doc in docs:
        text = build_embed_text_from_doc(doc, cwe_names)
        new_hash = compute_hash(text)
        if new_hash != doc.get("embed_hash"):
            to_embed.append((doc["_id"], text, new_hash))

    if verbose:
        print(f"  {len(to_embed)}/{len(docs)} need (re)embedding")

    # 3-5. Embed and write per batch so progress persists (a later run's hash
    # check then skips docs already done -- safe under throttling / interruption).
    bsize = batch_size or config.EMBED_BATCH_SIZE
    if max_batch_tokens:
        batches = list(_token_chunks(to_embed, max_tokens=max_batch_tokens, max_count=bsize))
    else:
        batches = list(_chunks(to_embed, bsize))
    done = 0
    for i, batch in enumerate(batches):
        resp = _embed_batch([t for (_, t, _) in batch])
        ops = [
            UpdateOne(
                {"_id": doc_id},
                {"$set": {"embed_text": text, "embed_hash": new_hash, "embedding": vec}},
            )
            for (doc_id, text, new_hash), vec in zip(batch, resp.embeddings)
        ]
        coll.bulk_write(ops, ordered=False)
        done += len(batch)
        if verbose:
            print(f"  ... {done}/{len(to_embed)} embedded + written")

        # Pace to respect unpaid-tier limits (skip after the final batch).
        if i < len(batches) - 1 and (target_tpm or min_interval):
            pace = 0.0
            if target_tpm:
                tokens = getattr(resp, "total_tokens", 0) or 0
                pace = tokens / target_tpm * 60.0
            time.sleep(max(min_interval, pace))

    return {"total": len(docs), "re_embedded": len(to_embed)}
