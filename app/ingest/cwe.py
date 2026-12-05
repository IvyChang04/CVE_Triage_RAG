"""MITRE CWE list -> in-memory lookup table (CWE-ID -> name). Not embedded.

Downloaded once (view 2000 = Comprehensive CWE Dictionary) and cached to data/.
Used to build human-readable weakness labels for CVE embed_text.
"""
from __future__ import annotations

import csv
import io
import json
import os
import zipfile

from app.http import get_with_retry

# View 2000 is the Comprehensive CWE Dictionary (covers every weakness).
CWE_CSV_ZIP_URL = "https://cwe.mitre.org/data/csv/2000.csv.zip"
_CACHE_PATH = os.path.join("data", "cwe_names.json")


def fetch_cwe_zip(url: str = CWE_CSV_ZIP_URL) -> bytes:
    resp = get_with_retry(url, headers={"Accept": "application/zip"})
    return resp.content


def parse_cwe_csv(zip_bytes: bytes) -> dict[str, str]:
    """Parse the zipped CWE CSV into {'CWE-502': 'Deserialization of Untrusted Data'}."""
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    csv_name = next(n for n in zf.namelist() if n.lower().endswith(".csv"))
    out: dict[str, str] = {}
    with zf.open(csv_name) as fh:
        reader = csv.DictReader(io.TextIOWrapper(fh, encoding="utf-8"))
        for row in reader:
            cwe_id = (row.get("CWE-ID") or "").strip()
            name = (row.get("Name") or "").strip()
            if cwe_id and name:
                out[f"CWE-{cwe_id}"] = name
    return out


def load_cwe_names(*, cache_path: str = _CACHE_PATH, refresh: bool = False) -> dict[str, str]:
    """Return the CWE-ID -> name lookup, using data/cwe_names.json as a cache."""
    if not refresh and os.path.exists(cache_path):
        with open(cache_path, encoding="utf-8") as fh:
            return json.load(fh)

    names = parse_cwe_csv(fetch_cwe_zip())
    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    with open(cache_path, "w", encoding="utf-8") as fh:
        json.dump(names, fh)
    return names
