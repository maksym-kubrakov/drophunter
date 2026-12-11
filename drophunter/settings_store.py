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
