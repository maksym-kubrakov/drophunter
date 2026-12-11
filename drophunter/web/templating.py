from datetime import datetime, timezone
from pathlib import Path

from fastapi.templating import Jinja2Templates

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def num(value) -> str:
    if value is None or value == "":
        return "—"
    try:
        f = float(value)
    except (TypeError, ValueError):
        return str(value)
    if f.is_integer():
        return f"{int(f):,}".replace(",", " ")
    return f"{f:,.1f}".replace(",", " ")


def dt(value, fmt: str = "%Y-%m-%d %H:%M") -> str:
    if not value:
        return "—"
    return value.strftime(fmt)


def ago(value) -> str:
    if not value:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    days = (datetime.now(timezone.utc) - value).days
    if days <= 0:
        return "сьогодні"
    return f"{days} дн. тому"


def days_since(value) -> int | None:
    if not value:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - value).days


templates.env.filters.update(num=num, dt=dt, ago=ago)
templates.env.globals.update(days_since=days_since)

UPLOAD_STATUS = {
    "analyzing": ("Аналіз…", "busy"),
    "ready": ("Готовий до імпорту", "ok"),
    "importing": ("Імпорт…", "busy"),
    "imported": ("Імпортовано", "done"),
    "failed": ("Помилка", "err"),
}
NORM_STATUS = {"OK": ("Домен", "ok"), "INVALID": ("Не домен", "err"), "EXCLUDED": ("Не продається", "muted")}
templates.env.globals.update(UPLOAD_STATUS=UPLOAD_STATUS, NORM_STATUS=NORM_STATUS)

RUN_STATUS = {
    "queued": ("У черзі", "busy"), "running": ("Іде", "busy"), "stopping": ("Зупиняється", "busy"),
    "paused": ("На паузі", "muted"), "done": ("Завершено", "done"), "failed": ("Помилка", "err"),
    "pending": ("Очікує", "muted"),
}
STAGE_LABELS = {"dns": "DNS", "candidates": "Кандидати", "prefilter": "Префільтр", "done": "Готово", "paused": "Пауза"}
DNS_LABELS = {"ALIVE": "Працює (ALIVE)", "NXDOMAIN": "Немає в зоні (NXDOMAIN)", "NO_NS": "Без NS (NO_NS)",
              "SERVFAIL": "Биті NS (SERVFAIL)", "ERROR": "Таймаут/помилка (ERROR)"}
PF_STATUS = {"PASS": ("Пройшов", "done"), "FAIL": ("Відсіяно", "err"), "BIN": ("Кошик", "muted")}
templates.env.globals.update(RUN_STATUS=RUN_STATUS, STAGE_LABELS=STAGE_LABELS, DNS_LABELS=DNS_LABELS, PF_STATUS=PF_STATUS)
