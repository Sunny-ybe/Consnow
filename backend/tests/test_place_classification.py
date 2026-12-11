"""Unit tests for classify_places (no network, no database)."""
import os
import sys
from pathlib import Path

os.environ.setdefault("MONGO_URL", "mongodb://localhost:27017")
os.environ.setdefault("DB_NAME", "consnow_test")
os.environ.setdefault("JWT_SECRET", "x" * 32)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server import classify_places  # noqa: E402

HOME = (33.4255, -111.9400)
WORK = (33.4500, -112.0700)   # ~12 km away
GYM = (33.4100, -111.9300)
CAFE = (33.4300, -111.9000)


def visit(vid, coords, start, end):
    return {"id": vid, "center_lat": coords[0], "center_lng": coords[1],
            "started_at": start, "ended_at": end, "place_name": vid}


def build_week():
    visits = []
    # Phoenix is UTC-7 all year. Local 22:00 -> 05:00 UTC next day.
    for day in range(7, 12):  # Mon Dec 7 .. Fri Dec 11, 2026
        visits.append(visit(f"home{day}", HOME, f"2026-12-{day:02d}T05:00:00Z", f"2026-12-{day:02d}T14:00:00Z"))
        visits.append(visit(f"work{day}", WORK, f"2026-12-{day:02d}T16:00:00Z", f"2026-12-{day:02d}T23:00:00Z"))
    for day in (7, 9, 11):
        visits.append(visit(f"gym{day}", GYM, f"2026-12-{day:02d}T23:30:00Z", f"2026-12-{day+1:02d}T00:30:00Z"))
    visits.append(visit("cafe", CAFE, "2026-12-08T23:30:00Z", "2026-12-09T00:00:00Z"))
    return visits


def test_labels_home_work_frequent_occasional():
    by_name = {p["place_name"]: p["place_type"] for p in classify_places(build_week(), "America/Phoenix")}
    assert by_name["home7"] == "home"
    assert by_name["work7"] == "work"
    assert by_name["gym7"] == "frequent"
    assert by_name["cafe"] == "occasional"


def test_nearby_visits_merge_into_one_place():
    a = visit("a", HOME, "2026-12-07T05:00:00Z", "2026-12-07T06:00:00Z")
    b = visit("b", (HOME[0] + 0.0005, HOME[1]), "2026-12-08T05:00:00Z", "2026-12-08T06:00:00Z")  # ~55 m
    places = classify_places([a, b], "America/Phoenix")
    assert len(places) == 1
    assert places[0]["visit_ids"] == ["a", "b"]


def test_single_night_is_not_home():
    v = visit("hotel", HOME, "2026-12-07T05:00:00Z", "2026-12-07T13:00:00Z")
    assert classify_places([v], "America/Phoenix")[0]["place_type"] == "occasional"


def test_timezone_changes_the_label():
    # Same UTC hours are night in Phoenix but working hours in Kolkata (UTC+5:30).
    visits = [visit(f"x{d}", HOME, f"2026-12-{d:02d}T05:00:00Z", f"2026-12-{d:02d}T10:00:00Z") for d in (7, 8)]
    assert classify_places(visits, "Asia/Kolkata")[0]["place_type"] == "work"
    assert classify_places(visits, "America/Phoenix")[0]["place_type"] == "home"
