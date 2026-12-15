"""Автоперевірка раз на N днів: коли наступна — чиста логіка без БД."""
from datetime import date, datetime, timezone

from drophunter.schedule import next_run, scheduled_params
from drophunter.settings_store import DEFAULTS


def S(**kw):
    return {**DEFAULTS, "schedule.enabled": True, "schedule.time": "04:00", "schedule.tz": "Europe/Kyiv", **kw}


def test_disabled():
    assert next_run({**DEFAULTS, "schedule.enabled": False}) is None


def test_first_run_today_and_catch_up():
    # 01:00 UTC = 03:00 Київ → сьогодні о 04:00
    n = next_run(S(), datetime(2026, 12, 11, 1, 0, tzinfo=timezone.utc))
    assert (n.day, n.hour, n.minute) == (11, 4, 0)
    # 10:00 Київ, ще жодної не було → «зараз» (наздоганяємо)
    now = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)
    assert next_run(S(), now) == now.astimezone(n.tzinfo)


def test_every_two_weeks():
    last = date(2026, 12, 11)
    n = next_run(S(), datetime(2026, 12, 12, 8, 0, tzinfo=timezone.utc), last=last)
    assert (n.month, n.day, n.hour) == (12, 25, 4)            # +14 днів, о 04:00
    n = next_run(S(**{"schedule.every_days": 7}), datetime(2026, 12, 12, tzinfo=timezone.utc), last=last)
    assert n.day == 18
    p = scheduled_params(S(), "2026-12-11")
    assert p["force_avail"] and p["scope"]["kind"] == "all" and "14" in p["scope"]["label"]
