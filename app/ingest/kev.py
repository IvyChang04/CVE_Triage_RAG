"""CISA KEV fetch + map to doc_type='cve' documents, idempotent upsert.

One JSON file, one request, no key. Top-level `catalogVersion`.

embed_text / embed_hash / embedding are added later by the embed pipeline (Phase 2).
This loader only writes the KEV-sourced metadata. The upsert splits KEV-owned fields
(always $set) from NVD-owned fields (description, cvss_score, severity -> $setOnInsert),
so a KEV re-run never clobbers NVD enrichment or stored embeddings.
"""
from __future__ import annotations

from pymongo import UpdateOne

from app import db
from app.http import get_with_retry

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def fetch_kev() -> dict:
    """Download the full KEV catalog JSON."""
    resp = get_with_retry(KEV_URL)
    return resp.json()


def _clean(s: object) -> str:
    return (s or "").strip() if isinstance(s, str) else ""


def kev_entry_to_doc(entry: dict) -> dict:
    """Map one KEV `vulnerabilities[]` entry to a CVE document.

    `description` here is KEV's shortDescription -- a placeholder that NVD's full
    description replaces in Phase 2. We also keep the raw short description in
    `kev_short_description`.
    """
    cve_id = _clean(entry.get("cveID"))
    cwes = sorted({_clean(c) for c in (entry.get("cwes") or []) if _clean(c)})
    short_desc = _clean(entry.get("shortDescription"))
    return {
        "_id": cve_id,
        "doc_type": "cve",
        "active": True,
        "cve_id": cve_id,
        "vendor": _clean(entry.get("vendorProject")),
        "product": _clean(entry.get("product")),
        "vulnerability_name": _clean(entry.get("vulnerabilityName")),
        "description": short_desc,  # NVD-owned downstream; placeholder for now
        "kev_short_description": short_desc,
        "cwe": cwes,
        "kev_date_added": _clean(entry.get("dateAdded")) or None,
        "kev_due_date": _clean(entry.get("dueDate")) or None,
        "required_action": _clean(entry.get("requiredAction")),
        "known_ransomware": _clean(entry.get("knownRansomwareCampaignUse")),
        "kev_notes": _clean(entry.get("notes")),
        "source": "kev",
    }


# Fields NVD owns downstream; set only on insert so a KEV re-run can't overwrite them.
_NVD_OWNED = ("description", "cvss_score", "severity")


def _to_upsert(doc: dict) -> UpdateOne:
    doc_id = doc["_id"]
    set_fields = {k: v for k, v in doc.items() if k not in ("_id", *_NVD_OWNED)}
    set_on_insert = {
        "description": doc.get("description", ""),
        "cvss_score": None,
        "severity": None,
    }
    return UpdateOne(
        {"_id": doc_id},
        {"$set": set_fields, "$setOnInsert": set_on_insert},
        upsert=True,
    )


def load_kev() -> dict:
    """Fetch KEV and upsert all entries. Returns a one-line summary dict.

    Does not embed and does not mark missing docs inactive -- that is the sync job's
    responsibility (Phase 6).
    """
    data = fetch_kev()
    vulns = data.get("vulnerabilities", [])
    ops: list[UpdateOne] = []
    skipped = 0
    for entry in vulns:
        doc = kev_entry_to_doc(entry)
        if not doc["_id"]:
            skipped += 1
            continue
        ops.append(_to_upsert(doc))

    if not ops:
        return {"catalog_version": data.get("catalogVersion"), "total": 0, "upserted": 0, "matched": 0, "skipped": skipped}

    result = db.docs().bulk_write(ops, ordered=False)
    return {
        "catalog_version": data.get("catalogVersion"),
        "total": len(vulns),
        "upserted": result.upserted_count,
        "matched": result.matched_count,
        "skipped": skipped,
    }
