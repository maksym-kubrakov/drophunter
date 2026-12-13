"""ГЕО сайту-джерела.

Правило:
1. Національна доменна зона сайту — головна: сайт.de → DE, навіть якщо його вигрузка прийшла в пачці «Польща».
2. Загальна зона (.com, .net, .io…) — беремо ГЕО пачки. Якщо той самий сайт приходив у пачках різних країн,
   ГЕО стає списком «IT,PL» — так видно, що воно сумнівне.
3. Вручну на сторінці «Джерела» можна виставити будь-яке ГЕО (одне чи кілька).
"""
from __future__ import annotations

import re

# ccTLD, які масово використовують як «загальні» — з них ГЕО не вгадуємо
GENERIC_CC = {"co", "io", "me", "tv", "ai", "cc", "fm", "gg", "ly", "to", "ws", "la", "sh", "ac", "eu", "su", "vc",
              "app", "dev"}
CC_TO_GEO = {"uk": "GB"}
MAX_CODES = 6

# Список країн для вибору ГЕО пачки (можна вписати й інший код)
GEO_NAMES = {"PL": "Польща", "IT": "Італія", "DE": "Німеччина", "ES": "Іспанія", "FR": "Франція", "RO": "Румунія",
             "CZ": "Чехія", "SK": "Словаччина", "HU": "Угорщина", "NL": "Нідерланди", "BE": "Бельгія",
             "AT": "Австрія", "CH": "Швейцарія", "PT": "Португалія", "GR": "Греція", "BG": "Болгарія",
             "HR": "Хорватія", "SI": "Словенія", "RS": "Сербія", "SE": "Швеція", "NO": "Норвегія", "DK": "Данія",
             "FI": "Фінляндія", "IE": "Ірландія", "GB": "Велика Британія", "UA": "Україна", "LT": "Литва",
             "LV": "Латвія", "EE": "Естонія", "TR": "Туреччина", "KZ": "Казахстан", "US": "США", "CA": "Канада",
             "MX": "Мексика", "BR": "Бразилія", "AR": "Аргентина", "CL": "Чилі", "AU": "Австралія",
             "IN": "Індія", "JP": "Японія"}
GEO_LIST = list(GEO_NAMES)


def from_zone(source_domain: str | None) -> str | None:
    """ГЕО за національною зоною сайту (shop.de → DE, x.com.pl → PL); None для загальних зон."""
    if not source_domain:
        return None
    tld = source_domain.rsplit(".", 1)[-1].lower()
    if len(tld) == 2 and tld not in GENERIC_CC:
        return CC_TO_GEO.get(tld, tld.upper())
    return None


def split(geo: str | None) -> list[str]:
    return [g for g in (geo or "").split(",") if g]


def clean(value: str | None) -> str | None:
    """«pl, it» / «PL IT» → «IT,PL». None — якщо порожньо або є некоректний код."""
    parts = [p for p in re.split(r"[\s,;/]+", (value or "").strip().upper()) if p]
    if not parts or not all(re.fullmatch(r"[A-Z0-9_-]{1,16}", p) for p in parts):
        return None
    return ",".join(sorted(set(parts))[:MAX_CODES])


def merge(*geos: str | None) -> str | None:
    codes = sorted({c for g in geos for c in split(g)})[:MAX_CODES]
    return ",".join(codes) or None


def for_source(source_domain: str | None, batch_geo: str | None, existing: str | None = None) -> str | None:
    """Підсумкове ГЕО джерела після чергової вигрузки."""
    return from_zone(source_domain) or merge(existing, batch_geo)


def is_mixed(geo: str | None) -> bool:
    return len(split(geo)) > 1
