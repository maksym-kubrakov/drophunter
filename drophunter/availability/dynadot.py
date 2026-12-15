"""Dynadot API (реєстратор): швидка пакетна перевірка доступності для багатьох зон одразу.

Реєстратор питає реєстр зони своїм прямим каналом, тож ліміти публічних RDAP/WHOIS (NASK: 1 запит / 15 хв
після «залпу») його не стосуються. Ліміт самого Dynadot (звичайний акаунт): 1 запит/с, до 5 доменів у запиті.

Як читаємо відповідь (головне правило проєкту — «вільний» лише за відповіддю реєстру):
- available = true → AVAILABLE (premium = yes → PREMIUM). Це відповідь реєстру на запит реєстратора (EPP check):
  на зарезервовані / під спором реєстр відповідає «недоступний», тож вона точніша за RDAP 404.
  Якщо Dynadot сам позначив відповідь як кеш (source = cache) або непевну (confidence = low) — перепитуємо реєстр зони.
  (Перевірено 2026-12-15: «Registry connection busy» в окремих зонах — Dynadot справді питає реєстр наживо.)
- available = false → зареєстрований. Деталі (термін, «скоро звільниться») все одно питаємо в реєстрі зони,
  а якщо він на паузі — пишемо «зайнятий (за Dynadot)», щоб прогін не стояв;
- кеш, низька впевненість, помилка, зона, якої Dynadot не продає → як раніше, реєстр зони.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from urllib.parse import quote

from drophunter.availability.base import AVAILABLE, PREMIUM, TAKEN, Result

API = "https://api.dynadot.com/restful/v2/domains/bulk_search"
SERVICE = "dynadot"


def api_key(conn=None) -> str:
    """Ключ з .env (DYNADOT_API_KEY) має пріоритет; інакше — введений у Налаштуваннях."""
    env = os.environ.get("DYNADOT_API_KEY", "").strip()
    if env or conn is None:
        return env
    row = conn.execute("SELECT value FROM settings WHERE key = 'dynadot.api_key'").fetchone()
    return str(row[0] or "").strip() if row else ""


def key_source(settings: dict | None = None) -> str | None:
    if os.environ.get("DYNADOT_API_KEY", "").strip():
        return ".env"
    if str((settings or {}).get("dynadot.api_key") or "").strip():
        return "Налаштування"
    return None


def batch_size(conn=None) -> int:
    if conn is not None:
        row = conn.execute("SELECT value FROM settings WHERE key = 'dynadot.batch'").fetchone()
        if row and row[0]:
            return max(1, min(100, int(row[0])))
    return 5


@dataclass
class Answer:
    """Відповідь Dynadot про один домен."""
    final: Result | None = None      # остаточний результат (вільний / преміум) — реєстр зони не питаємо
    fallback: Result | None = None   # «зайнятий» — якщо реєстр зони на паузі, пишемо це


def request_url(names: list[str]) -> str:
    # параметр timeout (з ним Dynadot повертає source/confidence) поки «у тестуванні» і для звичайних акаунтів дає 401
    return f"{API}?domain_name_list={quote(','.join(names), safe=',')}&show_price=false"


def parse(text: str) -> dict[str, dict]:
    """{домен: запис} з відповіді bulk_search (поля: domain_name, available, premium, source, confidence…)."""
    data = json.loads(text)
    body = data.get("data") if isinstance(data, dict) else None
    items = (body or {}).get("domain_result_list") if isinstance(body, dict) else None
    if items is None and isinstance(data, dict):
        items = data.get("domain_result_list")
    out = {}
    for it in items or []:
        if isinstance(it, dict) and it.get("domain_name"):
            out[str(it["domain_name"]).lower().rstrip(".")] = it
    return out


def _truthy(v) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        low = v.strip().lower()
        if low in ("yes", "true", "1"):
            return True
        if low in ("no", "false", "0"):
            return False
    return None


def interpret(item: dict | None, raw: str) -> Answer:
    if not item or item.get("details_error_message") or item.get("error"):
        return Answer()
    available = _truthy(item.get("available"))
    source = str(item.get("source") or "").lower()
    confidence = str(item.get("confidence") or "").lower()
    if available is True:
        if source == "cache" or confidence == "low":
            return Answer()          # з кешу або непевно — хай підтвердить реєстр зони
        if _truthy(item.get("premium")):
            return Answer(final=Result(PREMIUM, SERVICE, "Реєстр (через Dynadot): вільний, але преміум-ціна",
                                       raw=raw))
        return Answer(final=Result(AVAILABLE, SERVICE, "Реєстр (через Dynadot): не зареєстрований", raw=raw))
    if available is False:
        return Answer(fallback=Result(TAKEN, SERVICE, "Зареєстрований (за даними реєстру через Dynadot; "
                                      "термін і «скоро звільниться» уточнимо в реєстрі зони наступного разу)",
                                      raw=raw))
    return Answer()
