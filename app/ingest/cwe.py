"""MITRE CWE list -> in-memory lookup table (CWE-ID -> name). Not embedded.

Phase 1/2. Download the CSV once; used to build human-readable weakness labels
for CVE embed_text.
"""
from __future__ import annotations


def load_cwe_names(csv_path: str) -> dict[str, str]:
    """Return {'CWE-89': 'Improper Neutralization of ... (SQL Injection)', ...}."""
    raise NotImplementedError("Phase 1/2: parse CWE CSV")
