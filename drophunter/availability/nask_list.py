"""Щоденний список NASK «deleted_domains.txt» — .pl-домени, призначені до видалення з реєстру
(перевірено: у момент публікації вони ще зареєстровані, термін спливає ~через 4 тижні).

Формат (перевірено 2026-12-11): перший рядок — дата/час публікації («2026-12-11 08:12:41 CET»),
порожній рядок, далі по одному домену в рядку (~2–3 тис.; є й *.com.pl тощо).
Збіги з нашим всесвітом: подія в історії домену + негайна перевірка через NASK RDAP.
"""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from drophunter.availability.base import Deferred
from drophunter.availability.limiter import ServiceRegistry

log = logging.getLogger("drophunter.avail")

URL = "https://dns.pl/deleted_domains.txt"
KEY = "nask.deleted_last"
NAME_RX = re.compile(r"^[a-z0-9.-]+\.pl$")


def parse(text: str) -> tuple[str | None, list[str]]:
    lines = [ln.strip() for ln in text.splitlines()]
    stamp = None
    if lines and re.match(r"^\d{4}-\d{2}-\d{2}", lines[0]):
        stamp, lines = lines[0], lines[1:]
    names = sorted({ln.lower() for ln in lines if NAME_RX.match(ln.lower())})
    return stamp, names


async def _download(conn) -> str:
    from drophunter.availability import runner
    reg = ServiceRegistry(conn)
    svc = reg.get("nask_list", "nask_list")
    async with runner.NET_FACTORY() as net:
        async with svc.slot(max_wait=5):
            try:
                r = await net.get(URL)
            except Exception as e:  # noqa: BLE001
                svc.on_fail(f"{type(e).__name__}: {e}"[:200])
                raise
        if r.code != 200:
            svc.on_fail(f"HTTP {r.code}")
            raise RuntimeError(f"NASK deleted_domains.txt: HTTP {r.code}")
        svc.on_ok()
        reg.flush()
        return r.text


def fetch_and_apply(conn, force: bool = False) -> dict:
    """Завантажити список і позначити збіги. Повертає підсумок (його ж видно на сторінці Watchlist)."""
    prev = conn.execute("SELECT value FROM settings WHERE key=%s", (KEY,)).fetchone()
    prev = prev[0] if prev else {}
    try:
        text = asyncio.run(_download(conn))
    except Deferred as d:
        return {**prev, "error": f"сервіс на паузі: {d.reason}"}
    stamp, names = parse(text)
    summary = {"fetched_at": datetime.now(timezone.utc).isoformat(), "list_date": stamp, "count": len(names)}
    if not force and prev.get("list_date") == stamp and stamp:
        summary.update(matched=prev.get("matched", 0), matched_names=prev.get("matched_names", []),
                       matched_ids=[], note="список не змінився з минулого разу")
    else:
        rows = conn.execute("SELECT id, name, avail_status FROM domains WHERE name = ANY(%s)", (names,)).fetchall()
        ids = [r[0] for r in rows]
        with conn.transaction():
            for did, _name, st in rows:
                conn.execute("""INSERT INTO domain_events (domain_id, kind, from_state, to_state, details)
                                VALUES (%s, 'nask_deleted', %s, 'DELETED', %s)""",
                             (did, st, Jsonb({"list_date": stamp})))
            if ids:
                # перевірити якомога швидше, незважаючи на TTL
                conn.execute("UPDATE domains SET avail_checked_at = NULL WHERE id = ANY(%s)", (ids,))
        summary.update(matched=len(rows), matched_names=[r[1] for r in rows][:100], matched_ids=ids)
    conn.execute("""INSERT INTO settings (key, value, updated_at) VALUES (%s, %s, now())
                    ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()""",
                 (KEY, Jsonb({k: v for k, v in summary.items() if k != "matched_ids"})))
    log.info("NASK deleted list %s: %s доменів, збігів %s", stamp, len(names), summary.get("matched"))
    return summary
