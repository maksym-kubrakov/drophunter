"""Налаштування Ahrefs: поля й ціни з config/ahrefs.yaml, ключ і бюджети з .env / Налаштувань."""
from __future__ import annotations

import os
from functools import lru_cache

import yaml

from drophunter import config


@lru_cache(maxsize=1)
def load() -> dict:
    path = config.CONFIG_DIR / "ahrefs.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
    data.setdefault("endpoint", "https://api.ahrefs.com/v3/batch-analysis/batch-analysis")
    data.setdefault("limits_endpoint", "https://api.ahrefs.com/v3/subscription-info/limits-and-usage")
    data.setdefault("batch_size", 100)
    data.setdefault("min_cost", 50)
    data.setdefault("mode", "subdomains")
    data.setdefault("protocol", "both")
    data.setdefault("fields", {"url": 1, "domain_rating": 1, "refdomains_dofollow": 5})
    return data


def reload() -> None:
    load.cache_clear()


def fields() -> list[str]:
    return list(load()["fields"])


def row_cost() -> int:
    return int(sum(int(v) for v in load()["fields"].values()))


def batch_cost(n: int) -> int:
    return max(int(load()["min_cost"]), row_cost() * n) if n else 0


def forecast(n: int) -> int:
    """Прогноз units на n доменів (батчами по batch_size)."""
    size = int(load()["batch_size"])
    full, rest = divmod(n, size)
    return full * batch_cost(size) + batch_cost(rest)


def affordable(budget: float) -> int:
    """Скільки доменів максимум вміщається в бюджет (forecast монотонний → бінарний пошук)."""
    lo, hi = 0, int(budget) * max(1, int(load()["batch_size"])) + 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if forecast(mid) <= budget:
            lo = mid
        else:
            hi = mid - 1
    return lo


def api_key(settings: dict | None = None) -> str:
    """Ключ з .env (AHREFS_API_KEY) має пріоритет; інакше — введений у Налаштуваннях."""
    env = os.environ.get("AHREFS_API_KEY", "").strip()
    if env:
        return env
    return str((settings or {}).get("ahrefs.api_key") or "").strip()


def key_source(settings: dict | None = None) -> str | None:
    if os.environ.get("AHREFS_API_KEY", "").strip():
        return ".env"
    if str((settings or {}).get("ahrefs.api_key") or "").strip():
        return "Налаштування"
    return None
