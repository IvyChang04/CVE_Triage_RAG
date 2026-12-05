"""NVD API 2.0 enrichment.

apiKey header, max 120-day windows, paginate with startIndex/resultsPerPage.
Retry 403/429/5xx with exponential backoff (handled in app.http). ~0.6s between
calls with a key (NVD allows ~50 req / 30s with a key, ~5 without).
Rejected vulnStatus -> active: false.

Enrichment is resumable: docs carry `nvd_enriched: true` once filled, and the
default pass only fetches docs missing that flag. NVD is queried one cveId at a
time (the API has no batch-by-id endpoint); the modified-window helper is for sync.
"""
from __future__ import annotations

import time
from datetime import datetime
from typing import Iterator, Optional

from app import config, db
from app.http import get_with_retry


def _headers() -> dict:
    return {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}


def _default_interval() -> float:
    # With a key NVD allows ~50 req/30s (~0.6s); without, ~5 req/30s (~6s).
    return config.NVD_MIN_INTERVAL_SEC if config.NVD_API_KEY else 6.0


def _iso(dt: datetime) -> str:
    # NVD extended ISO-8601, millisecond precision, no timezone suffix.
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


# --- Parsing -------------------------------------------------------------

def _english_description(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return (d.get("value") or "").strip()
    return ""


def _cvss(cve: dict) -> tuple[Optional[float], Optional[str]]:
    """Return (base_score, severity), preferring CVSS v3.1 > v3.0 > v2."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if arr:
            m = arr[0]
            data = m.get("cvssData", {})
            score = data.get("baseScore")
            # v3 carries baseSeverity in cvssData; v2 carries it on the metric.
            severity = data.get("baseSeverity") or m.get("baseSeverity")
            severity = severity.upper() if isinstance(severity, str) else None
            return score, severity
    return None, None


def _cwes(cve: dict) -> list[str]:
    out = set()
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("lang") == "en":
                v = (d.get("value") or "").strip()
                if v.startswith("CWE-"):  # drop NVD-CWE-noinfo / NVD-CWE-Other
                    out.add(v)
    return sorted(out)


def nvd_to_fields(cve: dict) -> dict:
    """Extract the fields we store from an NVD `cve` object."""
    score, severity = _cvss(cve)
    return {
        "description": _english_description(cve),
        "cvss_score": score,
        "severity": severity,
        "nvd_cwe": _cwes(cve),
        "vuln_status": (cve.get("vulnStatus") or "").strip(),
        "nvd_published": cve.get("published"),
        "nvd_last_modified": cve.get("lastModified"),
        "nvd_enriched": True,
    }


# --- Fetching ------------------------------------------------------------

def fetch_nvd_by_id(cve_id: str) -> Optional[dict]:
    """Fetch the NVD `cve` object for one cveId, or None if not present."""
    resp = get_with_retry(config.NVD_API_BASE, headers=_headers(), params={"cveId": cve_id})
    vulns = resp.json().get("vulnerabilities", [])
    return vulns[0]["cve"] if vulns else None


def fetch_nvd_modified(start: datetime, end: datetime) -> Iterator[dict]:
    """Yield NVD `cve` objects modified in [start, end] (<=120 days), paginated."""
    base = {
        "lastModStartDate": _iso(start),
        "lastModEndDate": _iso(end),
        "resultsPerPage": config.NVD_PAGE_SIZE,
    }
    start_index = 0
    while True:
        resp = get_with_retry(
            config.NVD_API_BASE, headers=_headers(), params={**base, "startIndex": start_index}
        )
        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        for v in vulns:
            yield v["cve"]
        start_index += len(vulns)
        if not vulns or start_index >= data.get("totalResults", 0):
            break
        time.sleep(_default_interval())


# --- Orchestration -------------------------------------------------------

def enrich_from_nvd(
    cve_ids: Optional[list[str]] = None,
    *,
    limit: Optional[int] = None,
    interval: Optional[float] = None,
    verbose: bool = True,
) -> dict:
    """Enrich tracked CVE docs with NVD detail.

    Default (cve_ids=None): only docs not yet enriched (`nvd_enriched` unset).
    Writes each doc immediately so an interruption keeps progress.
    """
    coll = db.docs()
    if cve_ids is None:
        query = {"doc_type": "cve", "nvd_enriched": {"$ne": True}}
        cve_ids = [d["_id"] for d in coll.find(query, {"_id": 1})]
    if limit is not None:
        cve_ids = cve_ids[:limit]

    sleep = _default_interval() if interval is None else interval
    counts = {"requested": len(cve_ids), "enriched": 0, "rejected": 0, "not_found": 0, "failed": 0}

    for i, cve_id in enumerate(cve_ids):
        if i:
            time.sleep(sleep)
        try:
            cve = fetch_nvd_by_id(cve_id)
        except Exception as exc:  # noqa: BLE001 - keep going, report at end
            counts["failed"] += 1
            if verbose:
                print(f"  ! {cve_id}: {type(exc).__name__}: {exc}")
            continue

        if cve is None:
            counts["not_found"] += 1
            continue

        fields = nvd_to_fields(cve)
        if fields["vuln_status"].lower() == "rejected":
            fields["active"] = False
            counts["rejected"] += 1

        coll.update_one({"_id": cve_id}, {"$set": fields})
        counts["enriched"] += 1
        if verbose and counts["enriched"] % 100 == 0:
            print(f"  ... {counts['enriched']}/{counts['requested']} enriched")

    return counts
