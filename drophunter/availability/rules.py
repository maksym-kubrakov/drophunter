"""Правила зон з config/availability.yaml."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

import yaml

from drophunter import config


@lru_cache(maxsize=1)
def load() -> dict:
    return yaml.safe_load((config.CONFIG_DIR / "availability.yaml").read_text(encoding="utf-8")) or {}


def reload() -> None:
    load.cache_clear()
    _compiled.cache_clear()


@dataclass
class ZoneRule:
    zone: str | None                 # який ключ спрацював (None — default)
    method: str = "rdap"             # rdap / whois / none
    url: str | None = None           # база RDAP (з / в кінці); None — з IANA bootstrap
    server: str | None = None        # WHOIS-сервер для method=whois
    service: str | None = None       # чий ліміт (verisign, nask_rdap); None — rdap:<host> / whois:<server>
    confirm_free_whois: str | None = None   # сервер або "auto"
    nxdomain_registered: str | None = None
    nxdomain_window_days: int | None = None
    no_ns_registered: str | None = None
    premium_max_len: int | None = None
    whois_patterns: dict = field(default_factory=dict)
    # «Вільний» за WHOIS — лише якщо КОЖЕН непорожній рядок відповіді відомий (вільний шаблон / службовий футер).
    # Будь-яка додаткова приписка (напр. NASK: «The domain name is under dispute») → не вільний.
    whois_free_only: list = field(default_factory=list)


def zone_rule(suffix: str | None) -> ZoneRule:
    """Найточніше правило: shop.com.pl → com.pl → pl → default."""
    data = load()
    zones = data.get("zones") or {}
    if suffix:
        parts = suffix.split(".")
        for i in range(len(parts)):
            key = ".".join(parts[i:])
            if key in zones:
                return _mk(key, zones[key])
    return _mk(None, data.get("default") or {"method": "rdap", "confirm_free_whois": "auto"})


def _mk(key, d: dict) -> ZoneRule:
    known = ZoneRule.__dataclass_fields__
    return ZoneRule(zone=key, **{k: v for k, v in d.items() if k in known and k != "zone"})


def service_cfg(kind: str) -> dict:
    """kind: verisign / nask_rdap / rdap / whois / nask_list."""
    base = {"rate": 1, "burst": 2, "concurrency": 1, "cooldown": 120, "max_cooldown": 3600, "trip_after": 5}
    return {**base, **((load().get("services") or {}).get(kind) or {})}


def taken_recheck_days() -> int:
    """За скільки днів до кінця оплаченого терміну знову перевіряти зайнятий домен."""
    return int(load().get("taken_recheck_days", 30))


def ttl_hours() -> dict:
    return {"AVAILABLE": 24, "TAKEN": 168, "SOON_FREE": 24, "PREMIUM": 168, "RESERVED": 720, "UNKNOWN": 0,
            **(load().get("ttl_hours") or {})}


def soon_free_statuses() -> set[str]:
    return {s.replace(" ", "").lower() for s in (load().get("soon_free_statuses") or [])}


@lru_cache(maxsize=256)
def _compiled(patterns: tuple[str, ...]) -> tuple[re.Pattern, ...]:
    return tuple(re.compile(p, re.I | re.M) for p in patterns)


def match_any(text: str, patterns) -> str | None:
    """Перший патерн, що знайшовся в тексті (для пояснення «чому»)."""
    for rx in _compiled(tuple(patterns or ())):
        if rx.search(text):
            return rx.pattern
    return None


def matched_line(text: str, patterns) -> str | None:
    """Рядок відповіді, де спрацював патерн (щоб показати користувачу дослівно)."""
    for line in text.splitlines():
        if match_any(line, patterns):
            return line.strip()[:200]
    return None


def unknown_lines(text: str, allowed) -> list[str]:
    """Непорожні рядки, що не підпадають під жоден дозволений патерн."""
    return [ln.strip()[:200] for ln in text.splitlines() if ln.strip() and not match_any(ln, allowed)]


def generic_whois_patterns() -> dict:
    return load().get("whois_generic") or {}
