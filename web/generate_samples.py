"""Generate web/samples.json: precomputed triage results for the demo fallback.

Run from the repo root (venv active):  python web/generate_samples.py

These let the GitHub Pages UI work even when the API is down or rate-limited.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.generate.answer import triage  # noqa: E402

# Curated, covering each question type (last one exercises the no-match gate).
QUERIES = [
    "Our web server logs show JNDI lookups to an external LDAP server via Log4j",
    "OpenSSL bug that leaks server memory",
    "SMB vulnerability used by WannaCry",
    "Citrix NetScaler session token leak",
    "Netlogon elevation of privilege letting an attacker become domain admin",
    "MOVEit Transfer SQL injection leading to mass data theft",
    "Suspicious PowerShell spawned by a Microsoft Office process",
    "Linux kernel privilege escalation, not a remote exploit",
]

OUT = os.path.join(os.path.dirname(__file__), "samples.json")


def main() -> None:
    items = []
    for i, q in enumerate(QUERIES, 1):
        print(f"[{i}/{len(QUERIES)}] {q}")
        result = triage(q)
        items.append({"query": q, "result": {"query": q, **result}})

    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump({"samples": items}, fh, indent=2)
    print(f"Wrote {len(items)} samples to {OUT}")


if __name__ == "__main__":
    main()
