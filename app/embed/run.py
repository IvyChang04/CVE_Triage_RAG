"""Embed pipeline entry point.

Usage:
    python -m app.embed.run             # embed all active docs that changed
    python -m app.embed.run --limit 5   # embed at most N (testing)
    python -m app.embed.run --refresh-cwe
"""
from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="Build embed_text + embeddings for active docs.")
    parser.add_argument("--limit", type=int, default=None, help="Embed at most N docs.")
    parser.add_argument("--refresh-cwe", action="store_true", help="Re-download the CWE lookup.")
    parser.add_argument(
        "--throttle",
        action="store_true",
        help="Respect unpaid Voyage limits (~3 req/min, 10K TPM): small batches, slow.",
    )
    args = parser.parse_args()

    from app.embed.voyage import sync_embeddings
    from app.ingest.cwe import load_cwe_names

    cwe_names = load_cwe_names(refresh=args.refresh_cwe)
    print(f"CWE lookup: {len(cwe_names)} names")

    # Throttled: token-budgeted batches (<=7K tokens/request so no single request
    # exceeds the 10K TPM cap), adaptive pacing to ~8.5K TPM, >=21s between requests.
    throttle = (
        dict(batch_size=64, max_batch_tokens=7000, target_tpm=8500, min_interval=21.0)
        if args.throttle
        else {}
    )
    result = sync_embeddings(cwe_names=cwe_names, limit=args.limit, **throttle)
    print(f"Embeddings: {result['re_embedded']}/{result['total']} (re)embedded")


if __name__ == "__main__":
    main()
