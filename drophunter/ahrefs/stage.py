"""Етап Ahrefs: які домени тягнути, прогноз, бюджети, батчі, запис результатів і витрат."""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field

import psycopg
from psycopg.types.json import Jsonb

from drophunter.ahrefs import client, conf
from drophunter.availability.base import Deferred
from drophunter.availability.limiter import ServiceRegistry, parse_retry_after

log = logging.getLogger("drophunter.ahrefs")
SERVICE = "ahrefs"


class AhrefsStop(Exception):
    """Зупинити етап повністю (немає ключа, ключ недійсний, кінчились units, поганий запит)."""


def due_sql(include_soon: bool) -> str:
    statuses = "('AVAILABLE','PREMIUM','SOON_FREE')" if include_soon else "('AVAILABLE','PREMIUM')"
    return f"""norm_status = 'OK' AND prefilter_state = 'PASS' AND avail_status IN {statuses}
               AND (ah_fetched_at IS NULL OR ah_fetched_at < now() - make_interval(days => %(cache_days)s))"""


def due_rows(conn: psycopg.Connection, s: dict, scope: tuple[str, dict] | None = None) -> list[tuple[int, str]]:
    """scope — додаткова умова на домени (alias d) з параметрами: «лише мої сайти», джерело, ГЕО…"""
    sc, args = scope or ("TRUE", {})
    return conn.execute(
        f"SELECT d.id, d.name FROM domains d WHERE {due_sql(bool(s['ahrefs.include_soon_free']))} AND {sc} "
        "ORDER BY d.max_dr DESC NULLS LAST, d.sources_count DESC, d.id",
        {"cache_days": int(s["ahrefs.cache_days"]), **args}).fetchall()


def month_used(conn: psycopg.Connection) -> float:
    return float(conn.execute("""SELECT coalesce(sum(units), 0) FROM api_usage
                                 WHERE service=%s AND at >= date_trunc('month', now())""", (SERVICE,)).fetchone()[0])


def plan(conn: psycopg.Connection, s: dict, n_due: int | None = None, scope: tuple[str, dict] | None = None) -> dict:
    """Прогноз для екрана підтвердження: скільки доменів, скільки units, що дозволяють бюджети."""
    n = len(due_rows(conn, s, scope)) if n_due is None else n_due
    used = month_used(conn)
    budget_run = float(s["ahrefs.budget_run"])
    left_month = max(0.0, float(s["ahrefs.budget_month"]) - used)
    budget = min(budget_run, left_month)
    fit = min(n, conf.affordable(budget))
    return {"due": n, "forecast_all": conf.forecast(n), "fit": fit, "forecast": conf.forecast(fit),
            "row_cost": conf.row_cost(), "min_cost": int(conf.load()["min_cost"]),
            "budget_run": budget_run, "budget_month": float(s["ahrefs.budget_month"]),
            "month_used": used, "budget": budget, "fields": conf.fields()}


@dataclass
class Progress:
    total: int = 0
    done: int = 0
    missing: int = 0
    units: float = 0.0
    requests: int = 0
    cache_hits: int = 0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"total": self.total, "done": self.done, "missing": self.missing, "units": round(self.units, 1),
                "requests": self.requests, "cache_hits": self.cache_hits, "errors": self.errors[-5:]}


INT_COLS = {"ah_refdomains": "refdomains", "ah_refdomains_dofollow": "refdomains_dofollow",
            "ah_backlinks": "backlinks", "ah_traffic": "org_traffic", "ah_keywords": "org_keywords",
            "ah_linked_domains": "linked_domains"}


def _int(v):
    try:
        return int(round(float(v)))
    except (TypeError, ValueError):
        return None


def write_rows(conn: psycopg.Connection, ids: dict[str, int], res: client.BatchResult, run_id: int | None) -> int:
    n = 0
    with conn.transaction():
        for name, data in res.rows.items():
            did = ids.get(name)
            if did is None:
                continue
            vals = {col: _int(data.get(f)) for col, f in INT_COLS.items()}
            dr = data.get("domain_rating")
            conn.execute(f"""UPDATE domains SET ah_dr=%(dr)s, {", ".join(f"{c}=%({c})s" for c in INT_COLS)},
                             ah_data=%(data)s, ah_fetched_at=now() WHERE id=%(id)s""",
                         {**vals, "dr": float(dr) if dr is not None else None, "data": Jsonb(data), "id": did})
            conn.execute("INSERT INTO ahrefs_snapshots (domain_id, data, run_id) VALUES (%s, %s, %s)",
                         (did, Jsonb(data), run_id))
            n += 1
        conn.execute("""INSERT INTO api_usage (service, requests, units, run_id, details)
                        VALUES (%s, 1, %s, %s, %s)""",
                     (SERVICE, res.units, run_id, Jsonb({
                         "endpoint": "batch-analysis", "domains": len(ids), "rows": len(res.rows), "http": res.http,
                         "cache": res.cache, "expected": res.units_expected, "error": res.error})))
    return n


async def _post(http, svc, body: dict, attempts: int = 3, max_wait: float = 180):
    err = None
    for _ in range(attempts):
        async with svc.slot(max_wait):
            try:
                reply = await http.post(conf.load()["endpoint"], body)
            except Exception as e:  # noqa: BLE001
                err = f"{type(e).__name__}: {e}"[:200]
                svc.on_fail(err)
                continue
        if reply.code in (429, 503):
            err = f"HTTP {reply.code}"
            svc.on_throttle(parse_retry_after(reply.headers.get("retry-after")), err)
            continue
        if reply.code >= 500:
            err = f"HTTP {reply.code}"
            svc.on_fail(err)
            continue
        svc.on_ok()
        return reply, None
    return None, err


def run(conn: psycopg.Connection, rows: list[tuple[int, str]], key: str, budget: float, run_id: int | None = None,
        on_flush=None) -> Progress:
    """Тягнути метрики для rows (id, name) батчами, не виходячи за budget (units)."""
    return asyncio.run(_run(conn, rows, key, budget, run_id, on_flush))


async def _run(conn, rows, key, budget, run_id, on_flush) -> Progress:
    if not key:
        raise AhrefsStop("Ключ Ahrefs API не задано (Налаштування → Ahrefs або AHREFS_API_KEY у .env)")
    p = Progress(total=len(rows))
    size = int(conf.load()["batch_size"])
    reg = ServiceRegistry(conn)
    svc = reg.get(SERVICE, SERVICE)
    queue = list(rows)
    try:
        async with client.HTTP_FACTORY(key) as http:
            while queue:
                left = budget - p.units
                n = min(size, conf.affordable(left))
                if n <= 0:
                    p.errors.append(f"Бюджет вичерпано: витрачено {p.units:.0f} з {budget:.0f} units")
                    break
                chunk, queue = queue[:n], queue[n:]
                names = [nm for _, nm in chunk]
                try:
                    reply, err = await _post(http, svc, client.request_body(names))
                except Deferred as d:
                    until = f" до {d.until:%H:%M} UTC" if d.until else ""
                    p.errors.append(f"Ahrefs на паузі{until} ({d.reason}) — решту перевіримо пізніше")
                    break
                if reply is None:
                    p.errors.append(f"Ahrefs не відповів: {err}")
                    break
                res = client.parse_batch(names, reply)
                p.requests += 1
                p.units += res.units
                if res.cache == "hit":
                    p.cache_hits += 1
                got = write_rows(conn, dict((nm, i) for i, nm in chunk), res, run_id)
                p.done += got
                p.missing += len(chunk) - got
                if res.error:
                    if reply.code in (401, 403):
                        raise AhrefsStop(f"Ahrefs відмовив у доступі ({res.error}). Перевірте ключ і план API.")
                    if reply.code == 402 or "units" in (res.error or "").lower():
                        raise AhrefsStop(f"Ahrefs: {res.error}")
                    raise AhrefsStop(f"Ahrefs відхилив запит: {res.error}")
                if on_flush:
                    reg.flush()
                    on_flush(p)
    finally:
        reg.flush()
    return p


async def limits_and_usage(key: str) -> dict:
    """Безкоштовний запит залишку units (subscription-info/limits-and-usage)."""
    async with client.HTTP_FACTORY(key) as http:
        r = await http.get(conf.load()["limits_endpoint"])
    if r.code != 200:
        return {"error": f"HTTP {r.code}: {r.text[:200]}"}
    try:
        return r.json().get("limits_and_usage") or {}
    except ValueError:
        return {"error": "не-JSON відповідь"}
