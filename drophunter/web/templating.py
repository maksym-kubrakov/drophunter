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


def duration(start, end=None) -> str:
    """Тривалість «2 хв 05 с» між start і end (або зараз)."""
    if not start:
        return "—"
    end = end or datetime.now(timezone.utc)
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    sec = max(0, int((end - start).total_seconds()))
    if sec < 60:
        return f"{sec} с"
    if sec < 3600:
        return f"{sec // 60} хв {sec % 60:02d} с"
    return f"{sec // 3600} год {sec % 3600 // 60:02d} хв"


templates.env.filters.update(num=num, dt=dt, ago=ago)
templates.env.globals.update(days_since=days_since, duration=duration)

UPLOAD_STATUS = {
    "analyzing": ("Аналіз…", "busy"),
    "ready": ("Готовий до імпорту", "ok"),
    "importing": ("Імпорт…", "busy"),
    "imported": ("Імпортовано", "done"),
    "failed": ("Помилка", "err"),
}
NORM_STATUS = {"OK": ("Домен", "ok"), "INVALID": ("Не домен", "err"), "EXCLUDED": ("Не продається", "muted"),
               "SKIPPED": ("Пропущено (великий сайт)", "muted")}
templates.env.globals.update(UPLOAD_STATUS=UPLOAD_STATUS, NORM_STATUS=NORM_STATUS)

RUN_STATUS = {
    "queued": ("У черзі", "busy"), "running": ("Іде", "busy"), "stopping": ("Зупиняється", "busy"), "confirm": ("Чекає підтвердження", "accent"),
    "paused": ("На паузі", "muted"), "done": ("Завершено", "done"), "failed": ("Помилка", "err"),
    "pending": ("Очікує", "muted"),
}
STAGE_LABELS = {"dns": "DNS", "candidates": "Кандидати", "prefilter": "Префільтр", "avail": "Доступність", "ahrefs": "Ahrefs",
                "done": "Готово", "paused": "Пауза"}
AVAIL_STATUS = {
    "AVAILABLE": ("Вільний", "pass"), "PREMIUM": ("Преміум-ціна", "accent"), "SOON_FREE": ("Скоро звільниться", "busy"),
    "TAKEN": ("Зайнятий", "muted"), "RESERVED": ("Зарезервований", "err"), "UNKNOWN": ("Невідомо", "ok"),
}
AVAIL_HINT = {
    "AVAILABLE": "Реєстр зони підтвердив: не зареєстрований — можна реєструвати",
    "PREMIUM": "Вільний, але коротка назва в зоні з преміум-цінами — уточніть ціну в реєстратора",
    "SOON_FREE": "Зареєстрований, але не продовжений (знятий з DNS / redemption / pending delete) — у watchlist",
    "TAKEN": "Зареєстрований",
    "RESERVED": "Зарезервований реєстром — зареєструвати не можна",
    "UNKNOWN": "Джерело не дало однозначної відповіді — повторимо в наступному прогоні",
}
from drophunter.scoring import BADGES  # noqa: E402
templates.env.globals.update(AVAIL_STATUS=AVAIL_STATUS, AVAIL_HINT=AVAIL_HINT, BADGES=BADGES)
DNS_LABELS = {"ALIVE": "Працює (ALIVE)", "NXDOMAIN": "Немає в зоні (NXDOMAIN)", "NO_NS": "Без NS (NO_NS)",
              "SERVFAIL": "Биті NS (SERVFAIL)", "ERROR": "Таймаут/помилка (ERROR)"}
DNS_SHORT = {"ALIVE": "Працює", "NXDOMAIN": "Немає в зоні", "NO_NS": "Без NS", "SERVFAIL": "Биті NS",
             "ERROR": "Помилка"}
templates.env.globals.update(DNS_SHORT=DNS_SHORT)


def current_me(request):
    """Поточний користувач (None на сторінці входу)."""
    return getattr(request.state, "me", None)


templates.env.globals.update(current_me=current_me)
PF_STATUS = {"PASS": ("Пройшов", "pass"), "FAIL": ("Відсіяно", "err"), "BIN": ("Кошик", "muted")}
templates.env.globals.update(RUN_STATUS=RUN_STATUS, STAGE_LABELS=STAGE_LABELS, DNS_LABELS=DNS_LABELS, PF_STATUS=PF_STATUS)


def geo_fmt(value) -> str:
    """«IT,PL» → «IT · PL ⚠» (кілька ГЕО — сумнівне)."""
    from markupsafe import Markup, escape
    codes = [c for c in (value or "").split(",") if c]
    if not codes:
        return "—"
    if len(codes) == 1:
        return codes[0]
    return Markup(f'<span class="geo-mixed" title="Сайт із загальною зоною приходив у пачках різних країн — ГЕО сумнівне. '
                  f'Змініть вручну, якщо знаєте точно.">{escape(" · ".join(codes))} ⚠</span>')


templates.env.filters.update(geo=geo_fmt)


def _asset_version() -> str:
    """Мітка версії статики: після оновлення браузер бере свіжі app.css/app.js, а не з кешу."""
    import hashlib
    from pathlib import Path
    static = Path(__file__).parent / "static"
    h = hashlib.md5()
    for name in ("app.css", "app.js"):
        try:
            h.update((static / name).read_bytes())
        except OSError:
            pass
    return h.hexdigest()[:8]


templates.env.globals.update(ASSET_V=_asset_version())
