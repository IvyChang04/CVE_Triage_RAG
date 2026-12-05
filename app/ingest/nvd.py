"""NVD API 2.0 enrichment.

Phase 2. apiKey header, max 120-day windows, paginate with startIndex/resultsPerPage.
Retry 403/429/5xx with exponential backoff. ~0.6s between calls with a key.
Rejected vulnStatus -> active: false.
"""
from __future__ import annotations

from datetime import datetime


def fetch_nvd_by_id(cve_id: str) -> dict:
    """Fetch full NVD detail for one CVE by cveId."""
    raise NotImplementedError("Phase 2: NVD fetch by id")


def fetch_nvd_modified(start: datetime, end: datetime):
    """Yield CVEs with lastModStartDate/lastModEndDate in [start, end] (<=120 days)."""
    raise NotImplementedError("Phase 2: NVD modified-window fetch")


def nvd_to_fields(nvd_cve: dict) -> dict:
    """Extract description, CVSS score/severity, CWE IDs, CPE from an NVD record."""
    raise NotImplementedError("Phase 2: parse NVD record")
