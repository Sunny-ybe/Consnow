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
    clip_visit,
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


def local(parts):
    """Clipped parts as Phoenix 'day HH:MM' pairs, for readable asserts."""
    return [(s.strftime("%d %H:%M"), e.strftime("%d %H:%M")) for s, e in parts]


# --- the bug this fixes ------------------------------------------------------

def test_last_nights_visit_is_hidden_from_a_nine_to_five_friend():
    assert NINE_TO_FIVE.clip(phx(10, 23), phx(10, 23, 45)) == []


def test_a_visit_inside_the_hours_is_shown_whole():
    assert local(NINE_TO_FIVE.clip(phx(11, 10), phx(11, 12))) == [("11 10:00", "11 12:00")]


# --- visits that cross the edge of the hours are cut, not hidden -------------

def test_gym_from_4_45_to_7_shows_4_45_to_5():
    assert local(NINE_TO_FIVE.clip(phx(11, 16, 45), phx(11, 19))) == [("11 16:45", "11 17:00")]


def test_a_visit_that_starts_before_opening_shows_from_opening():
    assert local(NINE_TO_FIVE.clip(phx(11, 8, 30), phx(11, 10))) == [("11 09:00", "11 10:00")]


def test_a_visit_across_a_night_shows_both_days_but_not_the_night():
    parts = NINE_TO_FIVE.clip(phx(10, 16), phx(11, 10))
    assert local(parts) == [("10 16:00", "10 17:00"), ("11 09:00", "11 10:00")]


def test_overnight_hours_cover_a_visit_across_midnight():
    assert local(OVERNIGHT.clip(phx(10, 23), phx(11, 5))) == [("10 23:00", "11 05:00")]


# --- readings, and visits made of a single reading ----------------------------

def test_a_reading_inside_the_hours_is_kept():
    assert len(NINE_TO_FIVE.clip(phx(11, 10))) == 1


def test_a_reading_at_closing_time_is_hidden():
    # Matches the existing rule: 9 to 5 means hours 9 through 16.
    assert NINE_TO_FIVE.clip(phx(11, 17)) == []
    assert OVERNIGHT.clip(phx(11, 12)) == []


def test_a_visit_with_one_reading_counts_as_a_moment():
    assert len(NINE_TO_FIVE.clip(phx(11, 10), phx(11, 10))) == 1
    assert NINE_TO_FIVE.clip(phx(11, 23), phx(11, 23)) == []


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


# --- cutting a visit ---------------------------------------------------------

GYM = {
    "id": "gym", "started_at": phx(11, 16, 45), "ended_at": phx(11, 19),
    "center_lat": 33.40, "center_lng": -111.90, "last_lat": 33.41, "last_lng": -111.91,
}


def test_a_cut_visit_hides_where_they_were_after_closing():
    (start, end), = NINE_TO_FIVE.clip(GYM["started_at"], GYM["ended_at"])
    part = clip_visit(GYM, start, end)
    assert part["ended_at"] == phx(11, 17)
    assert (part["last_lat"], part["last_lng"]) == (33.40, -111.90)


def test_an_uncut_visit_keeps_its_last_position():
    visit = {**GYM, "started_at": phx(11, 10), "ended_at": phx(11, 12)}
    (start, end), = NINE_TO_FIVE.clip(visit["started_at"], visit["ended_at"])
    assert clip_visit(visit, start, end)["last_lat"] == 33.41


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


def test_skips_visits_outside_the_hours_and_cuts_the_rest_newest_first():
    cursor = FakeCursor(visits(  # newest first, as the endpoints sort them
        (phx(11, 23), phx(11, 23, 30)),  # night: hidden
        (phx(11, 16, 45), phx(11, 19)),  # cut to 16:45-17:00
        (phx(10, 2), phx(10, 3)),  # night: hidden
        (phx(9, 16), phx(10, 10)),  # across a night: two parts
    ))
    kept = asyncio.run(collect_within_hours(cursor, NINE_TO_FIVE, 10, "started_at", "ended_at"))
    assert [(v["id"], v["started_at"], v["ended_at"]) for v in kept] == [
        ("1", phx(11, 16, 45), phx(11, 17)),
        ("3", phx(10, 9), phx(10, 10)),
        ("3", phx(9, 16), phx(9, 17)),
    ]
    assert cursor.limited_to == SHARING_HOURS_MAX_SCAN


def test_stops_at_the_limit():
    cursor = FakeCursor(visits(*[(phx(11, h), phx(11, h, 30)) for h in (15, 14, 13, 12)]))
    kept = asyncio.run(collect_within_hours(cursor, NINE_TO_FIVE, 2, "started_at", "ended_at"))
    assert [v["id"] for v in kept] == ["0", "1"]


def test_without_hours_it_returns_the_first_records_unchanged():
    records = visits(*[(phx(11, h), phx(11, h)) for h in (1, 2, 3)])
    cursor = FakeCursor(records)
    kept = asyncio.run(collect_within_hours(cursor, None, 2, "started_at", "ended_at"))
    assert kept == records[:2]
    assert cursor.limited_to == 2
