"""Tests for sync window-splitting and first-run behavior (no network/DB)."""
from datetime import datetime, timedelta, timezone

import app.sync as sync_mod
from app.sync import _split_windows


def _dt(y, m, d):
    return datetime(y, m, d, tzinfo=timezone.utc)


def test_split_short_range_single_window():
    w = _split_windows(_dt(2024, 1, 1), _dt(2024, 1, 10))
    assert w == [(_dt(2024, 1, 1), _dt(2024, 1, 10))]


def test_split_long_range_into_120_day_windows():
    start, end = _dt(2024, 1, 1), _dt(2024, 1, 1) + timedelta(days=300)
    w = _split_windows(start, end)
    assert len(w) == 3  # 120 + 120 + 60
    # windows are contiguous and cover the whole range
    assert w[0][0] == start and w[-1][1] == end
    for a, b in zip(w, w[1:]):
        assert a[1] == b[0]
    assert all((b - a).days <= 120 for a, b in w)


def test_split_empty_when_start_not_before_end():
    assert _split_windows(_dt(2024, 1, 2), _dt(2024, 1, 1)) == []


def test_nvd_window_skipped_on_first_run(monkeypatch):
    # No watermark -> no backfill, updated count 0.
    monkeypatch.setattr(sync_mod, "_get_state", lambda _id: {})

    class FakeColl:
        def find(self, *a, **k):
            return iter([])

    summary = {}
    sync_mod._sync_nvd_window(FakeColl(), datetime.now(timezone.utc), summary)
    assert summary["nvd_updated"] == 0
    assert "skipped" in summary["nvd_window"]
