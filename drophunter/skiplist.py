"""Великі сайти, які не перевіряємо (google.com, youtube.com…): власний список + рейтинг Tranco.

Такі домени отримують norm_status='SKIPPED' з поясненням і не йдуть ні в DNS, ні в реєстри, ні в Ahrefs.
Якщо прибрати правило — домен повертається в 'OK' сам. Нічого не видаляється.

Формат правил (по одному на рядок, # — коментар):
  google.*     — бренд у будь-якій зоні (google.com, google.pl, google.com.ua)
  x.com        — точний домен
  *.gov.pl     — уся зона
"""
from __future__ import annotations

import csv
import io
import logging
import re
import zipfile
from datetime import datetime, timezone

import httpx
import psycopg

log = logging.getLogger(__name__)

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"     # постійне посилання на найсвіжіший список
TRANCO_STORE_MIN = 100_000
REFRESH_DAYS = 30

DEFAULT_LIST = [
    "# Пошук, соцмережі, відео",
    "google.*", "youtube.*", "youtu.be", "goo.gl", "g.co", "blogspot.*", "blogger.com", "gstatic.com",
    "googleapis.com", "googleusercontent.com", "googletagmanager.com", "doubleclick.net", "google-analytics.com",
    "facebook.*", "fb.com", "fb.me", "instagram.*", "whatsapp.*", "messenger.com", "threads.net",
    "twitter.com", "x.com", "t.co", "tiktok.*", "linkedin.*", "lnkd.in", "pinterest.*", "reddit.com", "redd.it",
    "snapchat.com", "telegram.*", "t.me", "discord.*", "vk.com", "ok.ru", "tumblr.com", "medium.com", "quora.com",
    "vimeo.com", "dailymotion.com", "twitch.tv", "spotify.com", "soundcloud.com", "netflix.com",
    "bing.com", "yahoo.*", "yandex.*", "baidu.com", "duckduckgo.com", "msn.com", "live.com", "outlook.com",
    "# Великі сервіси й магазини",
    "wikipedia.org", "wikimedia.org", "wikidata.org", "wiktionary.org", "archive.org", "w3.org",
    "amazon.*", "amzn.to", "ebay.*", "aliexpress.*", "alibaba.com", "apple.*", "microsoft.*", "office.com",
    "github.com", "github.io", "gitlab.com", "wordpress.com", "wordpress.org", "wp.com", "wix.com",
    "cloudflare.com", "paypal.*", "booking.com", "tripadvisor.*", "airbnb.*", "adobe.com", "dropbox.com",
    "zoom.us", "gravatar.com", "bit.ly", "tinyurl.com", "mozilla.org", "imdb.com", "trustpilot.com",
]

_RULE = re.compile(r"^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*(\.\*)?$")


def parse(rules: list[str]) -> tuple[list[str], list[str], list[str], list[str]]:
    """→ (точні, бренди, зони, некоректні рядки)."""
    exact, brands, zones, bad = [], [], [], []
    for raw in rules or []:
        r = raw.strip().lower()
        if not r or r.startswith("#"):
            continue
        if not _RULE.match(r) or (r.startswith("*.") and r.endswith(".*")):
            bad.append(raw.strip())
        elif r.endswith(".*"):
            brands.append(r[:-2])
        elif r.startswith("*."):
            zones.append(r[2:])
        else:
            exact.append(r)
    return exact, brands, zones, bad


def _match_sql() -> tuple[str, str]:
    m_list = ("(d.name = ANY(%(ex)s) OR split_part(d.name, '.', 1) = ANY(%(br)s) "
              "OR EXISTS (SELECT 1 FROM unnest(%(zn)s::text[]) z WHERE d.name LIKE '%%.' || z))")
    m_top = "(%(top)s > 0 AND EXISTS (SELECT 1 FROM popular_domains p WHERE p.name = d.name AND p.rank <= %(top)s))"
    return m_list, m_top


def apply(conn: psycopg.Connection, s: dict) -> dict:
    """Позначити / повернути домени за поточними правилами. Дешево: без зовнішніх запитів."""
    exact, brands, zones, _ = parse(s.get("skip.list") or [])
    p = {"ex": exact, "br": brands, "zn": zones, "top": int(s.get("skip.tranco_top") or 0)}
    m_list, m_top = _match_sql()
    with conn.transaction():
        listed = conn.execute(f"""UPDATE domains d SET norm_status = 'SKIPPED', updated_at = now(),
                norm_reason = 'У списку «Пропускати великі сайти»'
            WHERE d.norm_status = 'OK' AND {m_list}""", p).rowcount
        popular = conn.execute(f"""UPDATE domains d SET norm_status = 'SKIPPED', updated_at = now(),
                norm_reason = 'Популярний сайт: Tranco #' || (SELECT p.rank FROM popular_domains p WHERE p.name = d.name)
            WHERE d.norm_status = 'OK' AND {m_top}""", p).rowcount
        restored = conn.execute(f"""UPDATE domains d SET norm_status = 'OK', norm_reason = NULL, updated_at = now()
            WHERE d.norm_status = 'SKIPPED' AND NOT {m_list} AND NOT {m_top}""", p).rowcount
        total = conn.execute("SELECT count(*) FROM domains WHERE norm_status = 'SKIPPED'").fetchone()[0]
    return {"skipped": listed + popular, "restored": restored, "total": total}


def tranco_info(conn: psycopg.Connection) -> dict:
    row = conn.execute("SELECT value FROM settings WHERE key = 'skip.tranco_info'").fetchone()
    return (row[0] if row else None) or {}


def tranco_stale(conn: psycopg.Connection, s: dict) -> bool:
    if int(s.get("skip.tranco_top") or 0) <= 0:
        return False
    at = tranco_info(conn).get("at")
    if not at:
        return True
    return (datetime.now(timezone.utc) - datetime.fromisoformat(at)).days >= REFRESH_DAYS


def parse_tranco(data: bytes, limit: int) -> list[tuple[str, int]]:
    """ZIP або CSV «rank,domain» → [(domain, rank)] до limit."""
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = z.read(z.namelist()[0])
    out = []
    for row in csv.reader(io.StringIO(data.decode("utf-8", "replace"))):
        if len(row) < 2 or not row[0].strip().isdigit():
            continue
        rank = int(row[0])
        if rank > limit:
            break
        out.append((row[1].strip().lower().rstrip("."), rank))
    return out


HTTP_GET = None   # тести підміняють: callable(url) -> bytes


def refresh_tranco(conn: psycopg.Connection, s: dict) -> dict:
    """Завантажити свіжий рейтинг Tranco (≈ 8 МБ ZIP) і зберегти верх списку в popular_domains."""
    limit = max(TRANCO_STORE_MIN, int(s.get("skip.tranco_top") or 0))
    if HTTP_GET:
        data = HTTP_GET(TRANCO_URL)
    else:
        r = httpx.get(TRANCO_URL, timeout=120, follow_redirects=True,
                      headers={"User-Agent": "DropHunter/1.0 (domain research tool)"})
        r.raise_for_status()
        data = r.content
    rows = parse_tranco(data, limit)
    if len(rows) < 1000:
        raise ValueError(f"Tranco повернув підозріло короткий список ({len(rows)} рядків)")
    with conn.transaction():
        conn.execute("TRUNCATE popular_domains")
        with conn.cursor().copy("COPY popular_domains (name, rank) FROM STDIN") as cp:
            seen = set()
            for name, rank in rows:
                if name not in seen:
                    seen.add(name)
                    cp.write_row((name, rank))
        info = {"at": datetime.now(timezone.utc).isoformat(), "count": len(seen), "url": TRANCO_URL}
        conn.execute("""INSERT INTO settings (key, value) VALUES ('skip.tranco_info', %s)
                        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()""",
                     (psycopg.types.json.Jsonb(info),))
    log.info("tranco refreshed: %s domains", len(seen))
    return info
