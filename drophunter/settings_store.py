"""Налаштування, що змінюються з UI (таблиця settings), з дефолтами в коді."""
from sqlalchemy.orm import Session

from drophunter.models import Setting

DEFAULTS = {
    "sources.stale_days": 45,  # нагадування: вигрузка джерела старіша за N днів
}


def get_setting(db: Session, key: str):
    row = db.get(Setting, key)
    return row.value if row is not None else DEFAULTS.get(key)


def set_setting(db: Session, key: str, value) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
    db.commit()
