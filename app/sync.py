"""Daily sync job. Phase 6.

Usage: python -m app.sync

Watermark pattern: read last_synced_at, fetch changes since (minus 1h overlap),
upsert idempotently, and only advance the watermark after a full success.
See KICKOFF_GUIDE.md "Daily sync job".
"""
from __future__ import annotations


def sync() -> dict:
    """Run one sync pass. Returns a one-line-summary dict, e.g.
    {"updated": 12, "re_embedded": 2, "new": 1}.
    """
    raise NotImplementedError("Phase 6: implement KEV + NVD watermark sync")


if __name__ == "__main__":
    print(sync())
