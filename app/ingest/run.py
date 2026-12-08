"""Ingest entry point.

Usage:
    python -m app.ingest.run --source kev              # load KEV, then enrich via NVD
    python -m app.ingest.run --source kev --no-nvd     # load KEV only
    python -m app.ingest.run --source nvd              # NVD enrichment only (resumable)
    python -m app.ingest.run --source nvd --limit 5    # enrich just a few (testing)
    python -m app.ingest.run --source attack
"""
from __future__ import annotations

import argparse


def _run_kev() -> None:
    from app.ingest.kev import load_kev

    s = load_kev()
    print(
        f"KEV catalog {s['catalog_version']}: {s['total']} entries, "
        f"{s['upserted']} new, {s['matched']} updated, {s['skipped']} skipped"
    )


def _run_nvd(limit: int | None) -> None:
    from app.ingest.nvd import enrich_from_nvd

    c = enrich_from_nvd(limit=limit)
    print(
        f"NVD enrichment: {c['enriched']}/{c['requested']} enriched, "
        f"{c['rejected']} rejected(->inactive), {c['not_found']} not found, "
        f"{c['failed']} failed"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest a data source into MongoDB.")
    parser.add_argument(
        "--source",
        required=True,
        choices=["kev", "nvd", "attack"],
        help="kev = KEV load (+ NVD unless --no-nvd); nvd = NVD enrichment only; attack = ATT&CK",
    )
    parser.add_argument("--no-nvd", action="store_true", help="With --source kev, skip NVD enrichment.")
    parser.add_argument("--limit", type=int, default=None, help="Enrich at most N CVEs (NVD).")
    args = parser.parse_args()

    if args.source == "kev":
        _run_kev()
        if not args.no_nvd:
            _run_nvd(args.limit)
    elif args.source == "nvd":
        _run_nvd(args.limit)
    elif args.source == "attack":
        from app.ingest.attack import load_attack

        s = load_attack()
        print(
            f"ATT&CK: {s['total']} techniques, {s['upserted']} new, "
            f"{s['matched']} updated, {s['skipped']} skipped (revoked/deprecated/non-technique)"
        )
        print("Run `python -m app.embed.run --throttle` to embed the new techniques.")


if __name__ == "__main__":
    main()
