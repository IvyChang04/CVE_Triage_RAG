"""Ingest entry point.

Usage:
    python -m app.ingest.run --source kev
    python -m app.ingest.run --source attack
"""
from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest a data source into MongoDB.")
    parser.add_argument(
        "--source",
        required=True,
        choices=["kev", "attack"],
        help="kev = KEV + NVD enrichment; attack = MITRE ATT&CK techniques",
    )
    args = parser.parse_args()

    if args.source == "kev":
        raise NotImplementedError("Phase 1/2: run KEV + NVD ingest")
    elif args.source == "attack":
        raise NotImplementedError("Phase 3: run ATT&CK ingest")


if __name__ == "__main__":
    main()
