"""Налаштування, що змінюються з UI (таблиця settings), з дефолтами в коді."""
from sqlalchemy.orm import Session

from drophunter.models import Setting

DEFAULTS = {
    "sources.stale_days": 45,  # нагадування: вигрузка джерела старіша за N днів
    # --- DNS ---
    "dns.concurrency": 200,
    "dns.timeout": 4,
    "dns.attempts": 3,
    "dns.ttl_alive_days": 21,    # живі домени перевіряти раз на N днів
    "dns.ttl_dead_days": 3,      # NXDOMAIN / NO_NS / SERVFAIL — раз на N днів
    "dns.wildcard_ttl_hours": 24,
    # --- Префільтр ---
    "prefilter.min_dr": 10,              # DR з CSV ≥ N ...
    "prefilter.min_sources": 3,          # ... або ≥ N джерел
    "prefilter.min_networks": 2,         # ... з ≥ N різних мереж видань
    "prefilter.template_min_sources": 3, # «шаблонне посилання»: ≥ N джерел однієї мережі
    "prefilter.template_max_dr": 0,      # ... і DR ≤ N
    # Зони, дозволені для всіх гео
    "prefilter.zones_global": ["com", "net", "org", "info", "biz", "eu", "io", "co", "me", "tv"],
    # Дозволяти всі зони ccTLD гео джерела (PL → pl, com.pl, waw.pl ...; GB → uk, co.uk ...)
    "prefilter.zones_geo_cc": True,
    # Додаткові зони для конкретних гео: {"PL": ["de"], "RO": ["md"]}
    "prefilter.zones_by_geo": {},
    # --- Dynadot (реєстратор: швидка перевірка доступності) ---
    "dynadot.api_key": "",             # або DYNADOT_API_KEY у .env (має пріоритет)
    "dynadot.batch": 5,                # доменів в одному запиті (звичайний акаунт — 5, Bulk — 10, Super Bulk — 20)
    # --- Ahrefs (M4) ---
    "ahrefs.api_key": "",              # або AHREFS_API_KEY у .env (має пріоритет)
    "ahrefs.budget_run": 1000,         # units на один прогін (план невідомий → консервативно)
    "ahrefs.budget_month": 10000,      # units на календарний місяць
    "ahrefs.cache_days": 30,           # метрики свіжіші за N днів не тягнемо вдруге
    "ahrefs.include_soon_free": False, # тягнути й «Скоро звільняться» (інакше лише вільні)
    # --- Розклад (M5) ---
    "schedule.enabled": True,              # автоперевірка всіх доменів раз на schedule.every_days
    "schedule.every_days": 14,
    "schedule.time": "04:00",              # місцевий час
    "schedule.tz": "Europe/Kyiv",
    "schedule.weekdays": [0, 1, 2, 3, 4, 5, 6],   # 0 = понеділок
    "schedule.ahrefs_auto_units": 0,       # автопрогін: підтверджувати Ahrefs самому, якщо прогноз ≤ N units (0 = завжди питати)
    "schedule.confirm_expire_hours": 20,   # прогін, що чекає рішення довше, закривається без Ahrefs
    # --- Нагадування (M5) ---
    "remind.watchlist_days": 3,            # домен з watchlist звільняється протягом N днів
    "remind.later_days": 14,               # «Відкласти» — нагадати через N днів
    "remind.working_days": 7,              # «В роботі» довше N днів — купити чи відхилити?
    "remind.ahrefs_budget_pct": 80,
    "remind.recheck_days": 14,             # кандидати без повторної перевірки довше N днів
    "skip.tranco_top": 100_000,            # пропускати сайти з топ-N рейтингу Tranco (0 — вимкнено)
    "skip.list": None,                     # None → skiplist.DEFAULT_LIST
    "skip.tranco_error": "",        # витрачено ≥ N% місячного бюджету Ahrefs
    # --- Скор 0–100: ваги складових (сума = 100) і пороги ---
    "score.w_dr": 30,             # DR (Ahrefs; без нього — DR з CSV)
    "score.w_rd": 30,             # dofollow-донори
    "score.w_dofollow": 10,       # частка dofollow серед донорів
    "score.w_sources": 20,        # скільки наших джерел (мереж видань) на нього лінкує
    "score.w_traffic": 10,        # органічний трафік
    "score.dr_full": 50,          # DR, за який дається повний бал
    "score.rd_full": 300,         # dofollow-донорів для повного балу (шкала логарифмічна)
    "score.sources_full": 3,      # мереж-джерел для повного балу
    "score.traffic_full": 1000,   # трафіку для повного балу (логарифмічна)
    "score.recommend_min": 55,    # «Рекомендовано» від цього скору (і без ризиків)
    "score.linkfarm_linked": 500, # лінкує ≥ N доменів → схоже на лінкофарм/PBN
    "score.pen_linkfarm": 20,
    "score.dr_inflated_dr": 30,   # DR ≥ N ...
    "score.dr_inflated_rd": 15,   # ... при dofollow-донорах < N → можлива накрутка DR
    "score.pen_dr_inflated": 15,
    "score.pen_low_dofollow": 10, # dofollow < 25% донорів (від 30 донорів)
}

# Код гео → ccTLD, де вони відрізняються
GEO_TO_CC = {"GB": "uk"}


def geo_cc(geo: str | None) -> str | None:
    if not geo:
        return None
    return GEO_TO_CC.get(geo.upper(), geo.lower()) if len(geo) == 2 else None


def get_setting(db: Session, key: str):
    row = db.get(Setting, key)
    return row.value if row is not None else DEFAULTS.get(key)


def all_settings(db: Session, prefix: str = "") -> dict:
    rows = {r.key: r.value for r in db.query(Setting).filter(Setting.key.startswith(prefix)).all()}
    return {k: rows.get(k, v) for k, v in DEFAULTS.items() if k.startswith(prefix)}


def set_setting(db: Session, key: str, value) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
    db.commit()
