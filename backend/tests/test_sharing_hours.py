"""Unit tests for sharing hours: a friend sees only what happened inside them (no network, no database).

Times are UTC; America/Phoenix is UTC-7 all year (no daylight saving), so 16:00Z is 09:00 there.
"""
import asyncio
import os
import sys
from pathlib import Path

os.environ.setdefault("MONGO_URL", "mongodb://localhost:27017")
os.environ.setdefault("DB_NAME", "consnow_test")
os.environ.setdefault("JWT_SECRET", "x" * 32)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server import (  # noqa: E402
    SHARING_HOURS_MAX_SCAN,
    SharingHours,
    collect_within_hours,
    sharing_hours_for,
)

PHX = "America/Phoenix"
NINE_TO_FIVE = SharingHours(start=9, end=17, timezone=PHX)
OVERNIGHT = SharingHours(start=22, end=6, timezone=PHX)


def phx(day: int, hour: int, minute: int = 0) -> str:
    """ISO time in UTC for a Phoenix local time on 2026-12-<day>."""
    utc_hour = hour + 7
    return f"2026-12-{day + utc_hour // 24:02d}T{utc_hour % 24:02d}:{minute:02d}:00+00:00"


# --- the bug this fixes ------------------------------------------------------

def test_last_nights_visit_is_hidden_from_a_nine_to_five_friend():
    assert not NINE_TO_FIVE.covers(phx(10, 23), phx(10, 23, 45))


def test_a_visit_inside_the_hours_is_shown():
    assert NINE_TO_FIVE.covers(phx(11, 10), phx(11, 12))


# --- edges --------------------------------------------------------------------

def test_a_visit_that_runs_past_closing_is_hidden():
    assert not NINE_TO_FIVE.covers(phx(11, 16), phx(11, 19))


def test_a_visit_that_starts_before_opening_is_hidden():
    assert not NINE_TO_FIVE.covers(phx(11, 8, 30), phx(11, 10))


def test_a_visit_ending_exactly_at_closing_is_shown():
    assert NINE_TO_FIVE.covers(phx(11, 16), phx(11, 17))


def test_a_reading_at_closing_time_is_hidden():
    # Matches the existing rule: 9 to 5 means hours 9 through 16.
    assert not NINE_TO_FIVE.covers(phx(11, 17))


def test_overnight_hours_cover_a_visit_across_midnight():
    assert OVERNIGHT.covers(phx(10, 23), phx(11, 5))
    assert not OVERNIGHT.covers(phx(11, 12))


def test_a_visit_spanning_two_days_of_hours_is_hidden():
    # Inside 9-5 at both ends, but it covers the night in between.
    assert not NINE_TO_FIVE.covers(phx(10, 16), phx(11, 10))


def test_a_visit_with_no_end_counts_as_a_moment():
    assert NINE_TO_FIVE.covers(phx(11, 10), None)


# --- which friendships have hours --------------------------------------------

def test_all_day_sharing_has_no_hours():
    friendship = {"enabled_a": True, "freq_a": "10m", "window_start_a": 0, "window_end_a": 24}
    assert sharing_hours_for(friendship, "a", PHX) is None


def test_older_sharing_settings_have_no_hours():
    assert sharing_hours_for({"scope_a": "1h"}, "a", PHX) is None


def test_hours_are_read_for_the_owner_only():
    friendship = {
        "enabled_a": True, "window_start_a": 9, "window_end_a": 17,
        "enabled_b": True, "window_start_b": 0, "window_end_b": 24,
    }
    assert sharing_hours_for(friendship, "a", PHX) == NINE_TO_FIVE
    assert sharing_hours_for(friendship, "b", PHX) is None


# --- reading records from the database ---------------------------------------

class FakeCursor:
    """Stands in for a Motor cursor: supports .limit() and async iteration."""

    def __init__(self, records):
        self.records = records
        self.limited_to = None

    def limit(self, n):
        self.limited_to = n
        return self

    def __aiter__(self):
        self._it = iter(self.records[: self.limited_to])
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration


def visits(*spans):
    return [{"id": str(i), "started_at": s, "ended_at": e} for i, (s, e) in enumerate(spans)]


def test_skips_records_outside_the_hours_and_keeps_reading():
    cursor = FakeCursor(visits(
        (phx(11, 23), phx(11, 23, 30)),  # night: hidden
        (phx(11, 14), phx(11, 15)),
        (phx(10, 2), phx(10, 3)),  # night: hidden
        (phx(10, 10), phx(10, 11)),
        (phx(9, 10), phx(9, 11)),
    ))
    kept = asyncio.run(collect_within_hours(cursor, NINE_TO_FIVE, 2, "started_at", "ended_at"))
    assert [v["id"] for v in kept] == ["1", "3"]
    assert cursor.limited_to == SHARING_HOURS_MAX_SCAN


def test_without_hours_it_returns_the_first_records_unchanged():
    cursor = FakeCursor(visits(*[(phx(11, h), phx(11, h)) for h in (1, 2, 3)]))
    kept = asyncio.run(collect_within_hours(cursor, None, 2, "started_at", "ended_at"))
    assert [v["id"] for v in kept] == ["0", "1"]
    assert cursor.limited_to == 2
