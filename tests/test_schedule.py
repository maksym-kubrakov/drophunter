"""Розклад (M5): коли наступний прогін — чиста логіка без БД."""
from datetime import datetime, timezone

from drophunter.schedule import next_run
from drophunter.settings_store import DEFAULTS


def S(**kw):
    return {**DEFAULTS, "schedule.enabled": True, "schedule.time": "04:00", "schedule.tz": "Europe/Kyiv", **kw}


def test_disabled():
    assert next_run({**DEFAULTS}) is None


def test_later_today_and_catch_up():
    # 2026-12-11 — п'ятниця; 01:00 UTC = 03:00 Київ → сьогодні о 04:00
    n = next_run(S(), datetime(2026, 12, 11, 1, 0, tzinfo=timezone.utc))
    assert (n.day, n.hour, n.minute) == (11, 4, 0)
    # 10:00 Київ, сьогодні ще не було → «зараз» (наздоганяємо)
    now = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)
    assert next_run(S(), now) == now.astimezone(n.tzinfo)
    # уже був сьогодні → завтра о 04:00
    n = next_run(S(), now, done_today=True)
    assert (n.day, n.hour) == (12, 4)


def test_weekdays():
    # лише понеділок (0): з п'ятниці 11.12 → понеділок 14.12
    n = next_run(S(**{"schedule.weekdays": [0]}), datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc))
    assert (n.day, n.weekday(), n.hour) == (14, 0, 4)
    assert next_run(S(**{"schedule.weekdays": []}), datetime(2026, 12, 11, tzinfo=timezone.utc)) is None
