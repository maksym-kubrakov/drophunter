"""Розклад прогонів (M5): щодня в заданий час, з наздоганянням (якщо комп'ютер спав — прогін стартує, щойно прокинеться).

Тік — періодична задача кожні 10 хв. Нічого не запускає, якщо розклад вимкнено, сьогоднішній прогін уже був
або зараз іде інший прогін. Прогін, що чекає підтвердження Ahrefs довше за schedule.confirm_expire_hours,
закривається без Ahrefs (units не витрачаються), щоб не блокувати наступні.
"""
from __future__ import annotations

import logging
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

import psycopg
from psycopg.types.json import Jsonb

log = logging.getLogger("drophunter.schedule")

WEEKDAYS = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Нд"]


def _tz(s: dict) -> ZoneInfo:
    try:
        return ZoneInfo(str(s["schedule.tz"]))
    except Exception:  # noqa: BLE001
        return ZoneInfo("UTC")


def _days(s: dict) -> set[int]:
    """Порожній список = жодного дня (усі галочки зняті); None = щодня."""
    d = s.get("schedule.weekdays")
    return set(range(7)) if d is None else {int(x) for x in d}


def _slot(s: dict, day: date) -> datetime:
    hh, mm = (str(s["schedule.time"]) + ":0").split(":")[:2]
    return datetime.combine(day, time(int(hh) % 24, int(mm) % 60), _tz(s))


def next_run(s: dict, now: datetime | None = None, done_today: bool = False) -> datetime | None:
    """Коли наступний запланований прогін (для UI)."""
    if not s["schedule.enabled"]:
        return None
    days = _days(s)
    if not days:
        return None
    now = (now or datetime.now(timezone.utc)).astimezone(_tz(s))
    for i in range(8):
        d = now.date() + timedelta(days=i)
        if d.weekday() not in days or (i == 0 and done_today):
            continue
        slot = _slot(s, d)
        if i == 0 and slot <= now:
            return now           # сьогоднішній час уже минув, а прогону ще не було → найближчий тік
        return slot
    return None


def tick(conn: psycopg.Connection, s: dict, now: datetime | None = None) -> int | None:
    """Повертає id запущеного прогону або None."""
    if not s["schedule.enabled"]:
        return None
    now = now or datetime.now(timezone.utc)
    local = now.astimezone(_tz(s))
    today = local.date().isoformat()
    if local.weekday() not in _days(s) or local < _slot(s, local.date()):
        return None
    if conn.execute("SELECT 1 FROM runs WHERE params->>'scheduled_for' = %s", (today,)).fetchone():
        return None
    # прогін, що надто довго чекає рішення щодо Ahrefs, — закрити без Ahrefs
    expire = timedelta(hours=float(s["schedule.confirm_expire_hours"]))
    for rid, started in conn.execute("SELECT id, started_at FROM runs WHERE status='confirm'").fetchall():
        if now - started > expire:
            conn.execute("""UPDATE runs SET status='done', finished_at=now(),
                            stats = jsonb_set(stats, '{stages,ahrefs}', stats->'stages'->'ahrefs' || %s)
                            WHERE id=%s""", (Jsonb({"status": "expired"}), rid))
            log.info("run %s: Ahrefs не підтверджено за %s год — закрито без Ahrefs", rid, expire)
    if conn.execute("SELECT 1 FROM runs WHERE status IN ('queued','running','stopping','confirm')").fetchone():
        return None      # спробуємо на наступному тіку
    rid = conn.execute("""INSERT INTO runs (kind, status, params, stats) VALUES ('pipeline', 'queued', %s, '{}')
                          RETURNING id""", (Jsonb({"scheduled": True, "scheduled_for": today}),)).fetchone()[0]
    log.info("scheduled run %s for %s", rid, today)
    return rid
