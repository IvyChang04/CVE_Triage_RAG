"""CISA KEV fetch + map to doc_type='cve' documents.

Phase 1. One JSON file, one request, no key. Top-level `catalogVersion`.
"""
from __future__ import annotations

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_kev() -> dict:
    """Download the full KEV catalog JSON."""
    raise NotImplementedError("Phase 1: fetch KEV JSON")


def kev_entry_to_doc(entry: dict) -> dict:
    """Map one KEV `vulnerabilities[]` entry to a CVE document (fixed schema).

    See KICKOFF_GUIDE.md "CVE document". embed_text/embed_hash/embedding are added
    later by the embed pipeline.
    """
    raise NotImplementedError("Phase 1: map KEV entry -> cve document")
