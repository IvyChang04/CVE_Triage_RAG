"""Daily sync job. Phase 6.

Usage: python -m app.sync

Watermark pattern: read last_synced_at, fetch changes since (minus a 1h overlap),
upsert idempotently, re-embed only what changed, and advance the watermark only
after a full success. A crash leaves the watermark in place so the next run retries.
See KICKOFF_GUIDE.md "Daily sync job".
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app import config, db
from app.embed.voyage import sync_embeddings
from app.ingest.cwe import load_cwe_names
from app.ingest.kev import _to_upsert, fetch_kev, kev_entry_to_doc
from app.ingest.nvd import enrich_from_nvd, fetch_nvd_modified, nvd_to_fields

# Throttle embedding for the unpaid Voyage tier (safe even for large daily deltas).
_EMBED_THROTTLE = dict(batch_size=64, max_batch_tokens=7000, target_tpm=8500, min_interval=21.0)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _get_state(doc_id: str) -> dict:
    return db.sync_state().find_one({"_id": doc_id}) or {}


def _set_state(doc_id: str, **fields) -> None:
    db.sync_state().update_one({"_id": doc_id}, {"$set": fields}, upsert=True)


def _split_windows(start: datetime, end: datetime, max_days: int = 120) -> list[tuple[datetime, datetime]]:
    """Split [start, end] into <=max_days windows (NVD requires both bounds, <=120d)."""
    out: list[tuple[datetime, datetime]] = []
    cur = start
    while cur < end:
        nxt = min(cur + timedelta(days=max_days), end)
        out.append((cur, nxt))
        cur = nxt
    return out


def _sync_kev(coll, summary: dict) -> None:
    """Upsert KEV (only if catalogVersion changed), deactivate dropped CVEs, and
    enrich any CVE still missing NVD data. Sets kev state only on success."""
    kev = fetch_kev()
    catalog = kev.get("catalogVersion")
    summary["kev_catalog"] = catalog

    if _get_state("kev").get("version") == catalog:
        summary["kev_changed"] = False
        return
    summary["kev_changed"] = True

    docs = [d for d in (kev_entry_to_doc(e) for e in kev.get("vulnerabilities", [])) if d["_id"]]
    kev_ids = [d["_id"] for d in docs]

    coll.bulk_write([_to_upsert(d) for d in docs], ordered=False)

    # CVEs no longer in the catalog -> inactive (reappearing ones are reactivated by the upsert).
    deactivated = coll.update_many(
        {"doc_type": "cve", "_id": {"$nin": kev_ids}, "active": True},
        {"$set": {"active": False}},
    ).modified_count

    # Enrich anything not yet enriched (self-healing if a prior run died mid-enrich).
    enriched = {x["_id"] for x in coll.find({"doc_type": "cve", "nvd_enriched": True}, {"_id": 1})}
    to_enrich = [i for i in kev_ids if i not in enriched]
    enrich_counts = enrich_from_nvd(cve_ids=to_enrich, verbose=False) if to_enrich else {"enriched": 0}

    summary.update({
        "kev_total": len(kev_ids),
        "kev_deactivated": deactivated,
        "kev_enriched": enrich_counts["enriched"],
    })
    _set_state("kev", version=catalog)


def _sync_nvd_window(coll, run_started: datetime, summary: dict) -> None:
    """Pull NVD records modified since the watermark (minus 1h) and refresh tracked CVEs."""
    last = _get_state("nvd").get("last_synced_at")
    if not last:
        # First sync: initial ingest already enriched everything; no backfill needed.
        summary["nvd_updated"] = 0
        summary["nvd_window"] = "skipped (no watermark yet)"
        return

    since = datetime.fromisoformat(last) - timedelta(hours=1)
    tracked = {x["_id"] for x in coll.find({"doc_type": "cve"}, {"_id": 1})}
    updated = 0
    for start, end in _split_windows(since, run_started):
        for cve in fetch_nvd_modified(start, end):
            cid = cve.get("id")
            if cid not in tracked:
                continue
            fields = nvd_to_fields(cve)
            if fields["vuln_status"].lower() == "rejected":
                fields["active"] = False
            coll.update_one({"_id": cid}, {"$set": fields})
            updated += 1
    summary["nvd_updated"] = updated


def sync() -> dict:
    """Run one sync pass. Returns a one-line-summary dict."""
    run_started = _utcnow()
    coll = db.docs()
    summary: dict = {}

    _sync_kev(coll, summary)
    _sync_nvd_window(coll, run_started, summary)

    # Re-embed only docs whose embed_hash changed (new/updated description or CWEs).
    cwe_names = load_cwe_names()
    emb = sync_embeddings(cwe_names=cwe_names, verbose=False, **_EMBED_THROTTLE)
    summary["re_embedded"] = emb["re_embedded"]

    # Advance the watermark only after everything above succeeded.
    _set_state("nvd", last_synced_at=run_started.isoformat())
    summary["nvd_watermark"] = run_started.isoformat()
    return summary


if __name__ == "__main__":
    s = sync()
    print(
        f"sync: KEV {s.get('kev_catalog')} changed={s.get('kev_changed')} "
        f"(+{s.get('kev_enriched', 0)} enriched, {s.get('kev_deactivated', 0)} deactivated), "
        f"NVD {s.get('nvd_updated', 0)} updated, {s['re_embedded']} re-embedded"
    )
