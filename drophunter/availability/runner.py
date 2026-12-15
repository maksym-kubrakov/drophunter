"""Масова перевірка доступності: черга на кожен сервіс, щоб повільні (NASK) не гальмували швидких (Verisign).

Використовується етапом прогону і окремою задачею «Перевірити ще раз зараз».
"""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import urlparse

import psycopg

from drophunter.availability import dynadot, rules
from drophunter.availability.base import Deferred, Result
from drophunter.availability.bootstrap import Bootstrap
from drophunter.availability.checker import Checker
from drophunter.availability.limiter import ServiceRegistry, parse_retry_after
from drophunter.availability.net import Net

log = logging.getLogger("drophunter.avail")

# Фабрика мережі — у тестах підміняється фейком
NET_FACTORY = Net
# Черги, які й так швидкі — реєстратора для них не питаємо
FAST_GROUPS = {"verisign"}


@dataclass
class Progress:
    total: int = 0
    done: int = 0
    deferred: int = 0
    states: dict = field(default_factory=dict)
    groups: dict = field(default_factory=dict)   # service → {total, done, deferred, paused_until}


def due_sql(force: bool, skip_paid: bool = True) -> str:
    """Домени, які пора перевірити (TTL за статусом — config/availability.yaml).

    skip_paid: зайнятий домен, оплачений ще надовго, не звільниться раніше терміну — реєстр не питаємо
    (навіть у «перевірити все»), доки до кінця терміну не лишиться taken_recheck_days днів.
    Це головна економія запитів до реєстрів: зайнятих — більшість."""
    ttl = rules.ttl_hours()
    case = " ".join(f"WHEN '{k}' THEN {float(v)}" for k, v in ttl.items() if k.isalpha())
    base = ("norm_status = 'OK' AND prefilter_state = 'PASS' "
            "AND (avail_checked_at IS NULL OR avail_checked_at < %(started)s)")
    if skip_paid:
        days = int(rules.taken_recheck_days())
        base += (f" AND NOT (avail_status = 'TAKEN' AND avail_expires_at IS NOT NULL "
                 f"AND avail_expires_at > now() + make_interval(days => {days}))")
    if force:
        return base
    # «зайнятий» лише за Dynadot (реєстр зони тоді був на паузі) — уточнюємо так само часто, як «скоро звільниться»
    soon = float(ttl.get("SOON_FREE", 24))
    return base + (f" AND (avail_checked_at IS NULL OR avail_checked_at < now() - "
                   f"make_interval(secs => 3600 * (CASE WHEN avail_source = '{dynadot.SERVICE}' THEN {soon} "
                   f"ELSE CASE avail_status {case} ELSE 0 END END)))")


def group_key(suffix: str | None, name: str) -> str:
    """Черга, в яку піде домен (≈ сервіс, що його перевірятиме)."""
    rule = rules.zone_rule(suffix)
    if rule.method == "whois":
        return f"whois:{rule.server or (suffix or name).rsplit('.', 1)[-1]}"
    if rule.service:
        return rule.service
    if rule.url:
        return f"rdap:{urlparse(rule.url).hostname}"
    return f"rdap-tld:{(suffix or name).rsplit('.', 1)[-1]}"


def write_results(conn: psycopg.Connection, run_id: int | None, items: list[tuple[int, Result]]) -> None:
    with conn.transaction():
        for did, r in items:
            conn.execute("""
                INSERT INTO domain_events (domain_id, kind, from_state, to_state, run_id, details)
                SELECT id, 'availability', avail_status, %(st)s::text, %(run)s, jsonb_build_object('source', %(src)s::text)
                FROM domains WHERE id = %(id)s AND avail_status IS NOT NULL AND avail_status <> %(st)s::text""",
                         {"id": did, "st": r.status, "run": run_id, "src": r.source})
            conn.execute("""
                UPDATE domains SET avail_status=%(st)s::text, avail_source=%(src)s, avail_detail=%(det)s,
                       avail_registry_status=%(rs)s, avail_expires_at=%(exp)s, avail_checked_at=now(),
                       avail_changed_at = CASE WHEN avail_status IS DISTINCT FROM %(st)s::text THEN now() ELSE avail_changed_at END
                WHERE id=%(id)s""",
                         {"id": did, "st": r.status, "src": r.source[:64], "det": r.detail,
                          "rs": r.registry_status or None, "exp": r.expires_at})
            for svc, st, code, raw in [*r.extra, (r.source, r.status, r.http_code, r.raw)]:
                conn.execute("""INSERT INTO avail_checks (domain_id, service, status, http_code, raw, run_id)
                                VALUES (%s, %s, %s, %s, %s, %s)""", (did, svc[:64], st, code, raw, run_id))


async def check_rows(conn: psycopg.Connection, rows: list[tuple], run_id: int | None = None,
                     progress: Progress | None = None, on_flush=None, max_wait: float = 60.0) -> Progress:
    """rows: (id, name, suffix, dns_state). on_flush() викликається ~раз на секунду (там — зупинка/прогрес)."""
    prog = progress or Progress()
    prog.total += len(rows)
    groups: dict[str, list[tuple]] = defaultdict(list)
    for row in rows:
        groups[group_key(row[2], row[1])].append(row)
    for g, items in groups.items():
        prog.groups.setdefault(g, {"total": 0, "done": 0, "deferred": 0, "paused_until": None})
        prog.groups[g]["total"] += len(items)

    registry = ServiceRegistry(conn)
    buf: list[tuple[int, Result]] = []

    def flush() -> None:
        registry.flush()
        if buf:
            items = buf[:]
            buf.clear()
            write_results(conn, run_id, items)
            for _, r in items:
                prog.states[r.status] = prog.states.get(r.status, 0) + 1
        if on_flush:
            on_flush(prog)

    key = dynadot.api_key(conn)
    fallback: dict[int, Result] = {}

    async with NET_FACTORY() as net:
        checker = Checker(net, registry, Bootstrap(conn, net), max_wait=max_wait)

        if key:
            # 1) реєстратор: пакетами по кілька доменів, будь-які зони; вільні — одразу готові
            asked = [r for g, items in groups.items() if g not in FAST_GROUPS for r in items
                     if not (r[3] == "NO_NS" and rules.zone_rule(r[2]).no_ns_registered)]
            answers = await _dynadot_pass(net, registry, key, dynadot.batch_size(conn), asked, prog, flush,
                                          max_wait)
            for g in list(groups):
                keep = []
                for row in groups[g]:
                    a = answers.get(row[0])
                    if a and a.final:
                        buf.append((row[0], a.final))
                        prog.groups[g]["done"] += 1
                        prog.done += 1
                    else:
                        if a and a.fallback:
                            fallback[row[0]] = a.fallback
                        keep.append(row)
                groups[g] = keep

        async def run_group(g: str, items: list[tuple]) -> None:
            queue: asyncio.Queue = asyncio.Queue()
            for it in items:
                queue.put_nowait(it)
            gs = prog.groups[g]
            n_workers = max(1, int(rules.service_cfg(_kind(g))["concurrency"]))
            stop = asyncio.Event()

            async def worker():
                while not stop.is_set():
                    try:
                        did, name, suffix, dns_state = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    try:
                        r = await checker.check(name, suffix, dns_state)
                    except Deferred as d:
                        # сервіс на довгій паузі: у кого є відповідь реєстратора — пишемо її,
                        # решту черги відкладаємо (прогін дочекається паузи або наступного разу)
                        stop.set()
                        left = [(did, name, suffix, dns_state)]
                        while not queue.empty():
                            left.append(queue.get_nowait())
                        rest = 0
                        for it in left:
                            if it[0] in fallback:
                                buf.append((it[0], fallback[it[0]]))
                                gs["done"] += 1
                                prog.done += 1
                            else:
                                rest += 1
                        gs["deferred"] += rest
                        prog.deferred += rest
                        if rest:
                            gs["paused_until"] = d.until.isoformat() if d.until else None
                        return
                    if did in fallback:
                        if r.status == "UNKNOWN":
                            r = fallback[did]    # реєстр зони не відповів чітко — лишаємо відповідь реєстратора
                        elif r.status in ("AVAILABLE", "PREMIUM"):
                            # реєстратор каже «зайнятий», публічний сервіс — «вільний»: не ризикуємо
                            r = Result("UNKNOWN", f"{r.source}+{dynadot.SERVICE}",
                                       f"Суперечність: {r.detail.lower()}, а реєстр через Dynadot — «зайнятий» "
                                       "(можливо, зарезервований або під спором) — перевірте вручну",
                                       raw=r.raw, http_code=r.http_code, extra=r.extra)
                    buf.append((did, r))
                    gs["done"] += 1
                    prog.done += 1

            await asyncio.gather(*(worker() for _ in range(n_workers)))

        everything = asyncio.gather(*(run_group(g, items) for g, items in groups.items() if items))
        try:
            while not everything.done():
                await asyncio.wait({everything}, timeout=1.0)
                flush()
            everything.result()
        except BaseException:
            everything.cancel()
            await asyncio.gather(everything, return_exceptions=True)
            flush()
            raise
    return prog


async def _dynadot_pass(net, registry: ServiceRegistry, key: str, size: int, rows: list[tuple], prog: Progress,
                        flush, max_wait: float) -> dict[int, "dynadot.Answer"]:
    """Питаємо Dynadot пакетами. Будь-яка проблема (ключ, ліміт, мережа) — просто йдемо до реєстрів зон."""
    answers: dict[int, dynadot.Answer] = {}
    if not rows:
        return answers
    gs = prog.groups.setdefault(dynadot.SERVICE, {"total": 0, "done": 0, "deferred": 0, "paused_until": None})
    gs["total"] += len(rows)
    svc = registry.get(dynadot.SERVICE, dynadot.SERVICE)
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    todo, retried = list(rows), set()
    while todo:
        chunk, todo = todo[:size], todo[size:]
        url = dynadot.request_url([r[1] for r in chunk])
        reply = None
        for _ in range(2):
            try:
                async with svc.slot(max_wait):
                    try:
                        reply = await net.get(url, headers=headers)
                    except Exception as e:  # noqa: BLE001
                        svc.on_fail(f"{type(e).__name__}: {e}"[:200])
                        reply = None
                        continue
            except Deferred:
                return answers           # Dynadot на паузі — решту перевірять реєстри зон
            if reply.code == 429:
                svc.on_throttle(parse_retry_after(reply.headers.get("retry-after")) or 60.0, "HTTP 429")
                reply = None
                continue
            break
        if reply is None:
            continue
        if reply.code in (401, 403):
            svc.on_fail(f"HTTP {reply.code}: ключ Dynadot не прийнято — перевірте його в Налаштуваннях")
            return answers
        if reply.code != 200:
            svc.on_fail(f"HTTP {reply.code}")
            continue
        try:
            found = dynadot.parse(reply.text)
        except ValueError:
            svc.on_fail("Dynadot повернув не-JSON")
            continue
        svc.on_ok()
        raw = reply.text[:5000]
        for row in chunk:
            item = found.get(row[1].lower()) or {}
            busy = "busy" in str(item.get("details_error_message") or "").lower()
            if busy and row[0] not in retried:      # «Registry connection busy» — спробуємо ще раз наприкінці
                retried.add(row[0])
                todo.append(row)
                continue
            answers[row[0]] = dynadot.interpret(item or None, raw)
            gs["done"] += 1
        flush()
    return answers


def _kind(group: str) -> str:
    if group in ("verisign", "nask_rdap"):
        return group
    return "whois" if group.startswith("whois:") else "rdap"


def check_ids(conn: psycopg.Connection, ids: list[int], run_id: int | None = None) -> Progress:
    """Синхронна обгортка: перевірити конкретні домени зараз (кнопка в картці, список NASK)."""
    rows = conn.execute("SELECT id, name, suffix, dns_state FROM domains WHERE id = ANY(%s) AND norm_status='OK'",
                        (ids,)).fetchall()
    if not rows:
        return Progress()
    return asyncio.run(check_rows(conn, [tuple(r) for r in rows], run_id, max_wait=120.0))

