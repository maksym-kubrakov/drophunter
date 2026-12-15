"""Автоперевірка всіх доменів раз на N днів (schedule.every_days, за замовчуванням 14) у заданий час,
з наздоганянням (якщо комп'ютер спав — прогін стартує, щойно прокинеться).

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



def _tz(s: dict) -> ZoneInfo:
    try:
        return ZoneInfo(str(s["schedule.tz"]))
    except Exception:  # noqa: BLE001
        return ZoneInfo("UTC")


def every_days(s: dict) -> int:
    return max(1, int(s.get("schedule.every_days") or 14))


def _slot(s: dict, day: date) -> datetime:
    hh, mm = (str(s["schedule.time"]) + ":0").split(":")[:2]
    return datetime.combine(day, time(int(hh) % 24, int(mm) % 60), _tz(s))


def next_run(s: dict, now: datetime | None = None, last: date | None = None) -> datetime | None:
    """Коли наступна автоперевірка. last — день попередньої; без неї — сьогодні в заданий час."""
    if not s["schedule.enabled"]:
        return None
    now = (now or datetime.now(timezone.utc)).astimezone(_tz(s))
    day = last + timedelta(days=every_days(s)) if last else now.date()
    slot = _slot(s, day)
    return now if slot <= now else slot          # пропущений час (комп'ютер спав) → наздоганяємо одразу


# Від чого відраховувати N днів: попередня автоперевірка, а якщо її ще не було — перше завантаження
# (на порожній базі автоперевірки немає).
LAST_SQL = ("SELECT coalesce((SELECT max((params->>'scheduled_for')::date) FROM runs WHERE params ? 'scheduled_for'), "
            "(SELECT min(created_at)::date FROM uploads))")


def last_scheduled(conn) -> date | None:
    row = conn.execute(LAST_SQL).fetchone()
    return row[0] if row else None


def upcoming(s: dict, last: date | None, now: datetime | None = None) -> datetime | None:
    """Для UI і тіку: без жодного завантаження — нічого не плануємо."""
    return next_run(s, now, last) if last else None


def scheduled_params(s: dict, today: str) -> dict:
    """Автоперевірка: усі домени заново (DNS + реєстри); зайняті й оплачені надовго реєстр не питаємо."""
    n = every_days(s)
    return {"scheduled": True, "scheduled_for": today, "force_dns": True, "force_avail": True,
            "scope": {"kind": "all", "user": None, "label": f"Автоперевірка всіх доменів (раз на {n} дн.)"}}


def tick(conn: psycopg.Connection, s: dict, now: datetime | None = None) -> int | None:
    """Повертає id запущеного прогону або None."""
    if not s["schedule.enabled"]:
        return None
    now = now or datetime.now(timezone.utc)
    due = upcoming(s, last_scheduled(conn), now)
    if due is None or due > now.astimezone(_tz(s)):
        return None
    today = now.astimezone(_tz(s)).date().isoformat()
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
                          RETURNING id""", (Jsonb(scheduled_params(s, today)),)).fetchone()[0]
    log.info("scheduled run %s for %s", rid, today)
    return rid
