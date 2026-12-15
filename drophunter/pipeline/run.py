"""Прогін воронки: DNS → кандидати → префільтр → доступність (M3) → скор → Ahrefs (M4, з підтвердженням) → скор.

Прогін можна зупинити й продовжити: уже перевірені в цьому прогоні домени
(dns_checked_at ≥ started_at) не перевіряються вдруге.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

import psycopg
from psycopg.types.json import Jsonb

from drophunter import config, scoring, zones
from drophunter.ahrefs import conf as ahrefs_conf
from drophunter.ahrefs import stage as ahrefs_stage
from drophunter.db import SessionLocal, pg_connect
from drophunter.pipeline import dnscheck
from drophunter.pipeline.prefilter import run_prefilter
from drophunter.settings_store import all_settings

log = logging.getLogger("drophunter.run")

BATCH = 2000
DEAD_STATES = ("NXDOMAIN", "NO_NS", "SERVFAIL")


class Stopped(Exception):
    pass


class RunCtx:
    def __init__(self, conn: psycopg.Connection, run_id: int):
        self.conn = conn
        self.id = run_id
        row = conn.execute("SELECT stats, params, started_at FROM runs WHERE id=%s", (run_id,)).fetchone()
        self.stats: dict = row[0] or {}
        self.params: dict = row[1] or {}
        self.started_at: datetime = row[2]
        self._last_save = 0.0

    def save(self, force: bool = False) -> None:
        if force or time.monotonic() - self._last_save > 1.5:
            self.conn.execute("UPDATE runs SET stats=%s WHERE id=%s", (Jsonb(self.stats), self.id))
            self._last_save = time.monotonic()

    def stage(self, name: str, **kw) -> None:
        self.stats["stage"] = name
        self.stats.setdefault("stages", {}).setdefault(name, {}).update(kw)
        self.save(force=True)

    def check_stop(self) -> None:
        st = self.conn.execute("SELECT status FROM runs WHERE id=%s", (self.id,)).fetchone()[0]
        if st == "stopping":
            raise Stopped()

    def status(self, status: str, error: str | None = None) -> None:
        fin = datetime.now(timezone.utc) if status in ("done", "failed", "paused") else None
        self.conn.execute("UPDATE runs SET status=%s, error=%s, finished_at=%s, stats=%s WHERE id=%s",
                          (status, error, fin, Jsonb(self.stats), self.id))


def _settings() -> dict:
    with SessionLocal() as db:
        return all_settings(db)


def scope_sql(params: dict) -> tuple[str, dict]:
    """Які домени бере цей прогін (alias d). Порожній scope — усі.
    scope = {"user": id — лише сайти користувача, "sources": [id], "geo": ["PL"], "names": ["a.pl"]}"""
    sc = params.get("scope") or {}
    conds, args = [], {}
    if sc.get("user"):
        conds.append("EXISTS (SELECT 1 FROM links l_ JOIN user_sources us_ ON us_.source_id = l_.source_id "
                     "WHERE l_.domain_id = d.id AND us_.user_id = %(sc_user)s)")
        args["sc_user"] = int(sc["user"])
    if sc.get("sources"):
        conds.append("EXISTS (SELECT 1 FROM links l_ WHERE l_.domain_id = d.id AND l_.source_id = ANY(%(sc_src)s))")
        args["sc_src"] = [int(x) for x in sc["sources"]]
    if sc.get("geo"):
        conds.append("EXISTS (SELECT 1 FROM links l_ JOIN sources s_ ON s_.id = l_.source_id "
                     "WHERE l_.domain_id = d.id AND string_to_array(s_.geo, ',') && %(sc_geo)s::text[])")
        args["sc_geo"] = list(sc["geo"])
    if sc.get("kind") == "names":
        conds.append("d.name = ANY(%(sc_names)s)")
        args["sc_names"] = list(sc.get("names") or [])
    return (" AND ".join(conds) or "TRUE"), args


def stage_skip(ctx: RunCtx, s: dict) -> None:
    """Великі сайти (свій список + Tranco) не перевіряємо. Tranco оновлюється раз на 30 днів — у прогоні,
    який запустив користувач (без фонових автозавантажень)."""
    from drophunter import skiplist
    st: dict = {}
    try:
        if skiplist.tranco_stale(ctx.conn, s):
            st["tranco"] = skiplist.refresh_tranco(ctx.conn, s).get("count")
    except Exception as e:  # noqa: BLE001 — без свіжого Tranco прогін іде далі зі старим / власним списком
        log.warning("tranco refresh failed: %s", e)
        st["tranco_error"] = f"{type(e).__name__}: {e}"[:200]
    st.update(skiplist.apply(ctx.conn, s))
    ctx.stage("skip", status="done", **st)


def run_pipeline(run_id: int) -> None:
    with pg_connect() as conn:
        conn.autocommit = True
        ctx = RunCtx(conn, run_id)
        if conn.execute("SELECT status FROM runs WHERE id=%s", (run_id,)).fetchone()[0] == "stopping":
            ctx.status("paused")
            return
        ctx.status("running")
        s = _settings()
        try:
            only_pf, only_av = ctx.params.get("only_prefilter"), ctx.params.get("only_avail")
            if ctx.params.get("phase") != "ahrefs":   # після підтвердження Ahrefs — одразу до нього
                if not only_pf:
                    stage_skip(ctx, s)
                if not only_pf and not only_av:
                    stage_dns(ctx, s)
                if not only_av:
                    stage_candidates(ctx)
                    ctx.stage("prefilter", status="running")
                    ctx.stage("prefilter", status="done", **run_prefilter(conn, s))
                if not only_pf:
                    stage_availability(ctx)
            sc = scope_sql(ctx.params)
            if not only_pf:
                scoring.rescore(conn, s, run_id=ctx.id)
                if stage_ahrefs(ctx, s):
                    ctx.stats["funnel"] = funnel(conn, sc)
                    ctx.stats["stage"] = "ahrefs"
                    ctx.status("confirm")      # чекаємо рішення користувача: витрачати units чи ні
                    return
                ctx.stage("score", status="done", scored=scoring.rescore(conn, s, run_id=ctx.id))
            ctx.stats["funnel"] = funnel(conn, sc)
            ctx.stats["diff"] = run_diff(conn, ctx.id, ctx.started_at, sc)
            ctx.stats["stage"] = "done"
            ctx.status("done")
        except Stopped:
            ctx.stats["stage"] = "paused"
            ctx.status("paused")
            log.info("run %s paused", run_id)
        except dnscheck.ControlsFailed as e:
            ctx.status("failed", str(e))
        except Exception as e:
            log.exception("run %s failed", run_id)
            ctx.status("failed", f"{type(e).__name__}: {e}")
            raise


# ---------- DNS ----------

def _due_sql(force: bool) -> str:
    base = "norm_status = 'OK' AND (dns_checked_at IS NULL OR dns_checked_at < %(started)s)"
    if force:
        return base
    return base + """ AND (
        dns_state IS NULL OR dns_state = 'ERROR'
        OR (dns_state = 'ALIVE' AND dns_checked_at < now() - make_interval(days => %(ttl_alive)s))
        OR (dns_state IN ('NXDOMAIN','NO_NS','SERVFAIL') AND dns_checked_at < now() - make_interval(days => %(ttl_dead)s))
    )"""


def make_checker(s: dict) -> dnscheck.DnsChecker:
    return dnscheck.DnsChecker(config.DNS_RESOLVER, port=config.DNS_PORT, timeout=float(s["dns.timeout"]),
                               attempts=int(s["dns.attempts"]), concurrency=int(s["dns.concurrency"]))


def stage_dns(ctx: RunCtx, s: dict) -> None:
    conn = ctx.conn
    sc, sc_args = scope_sql(ctx.params)
    params = {"started": ctx.started_at, "ttl_alive": int(s["dns.ttl_alive_days"]),
              "ttl_dead": int(s["dns.ttl_dead_days"]), **sc_args}
    where = f"({_due_sql(bool(ctx.params.get('force_dns')))}) AND {sc}"
    ctx.stage("dns", status="controls")

    try:
        checker = make_checker(s)
    except OSError as e:
        raise dnscheck.ControlsFailed(f"DNS-резолвер «{config.DNS_RESOLVER}» недоступний: {e}") from e
    ctrl = dnscheck.run_async(dnscheck.run_controls(checker, **zones.dns_controls()))
    ctx.stage("dns", controls=ctrl.lines)
    if not ctrl.ok:
        raise dnscheck.ControlsFailed(
            "Контрольні DNS-запити не пройшли — DNS підмінений (провайдер/VPN) або резолвер не працює. "
            "Прогін зупинено, щоб не отримати хибних «вільних». " + " · ".join(ctrl.lines))

    stage_wildcards(ctx, checker, s)
    stage_sources_dns(ctx, checker)

    total = conn.execute(f"SELECT count(*) FROM domains d WHERE {where}", params).fetchone()[0]
    st = ctx.stats["stages"]["dns"]
    st.setdefault("done", 0)
    st.setdefault("states", {})
    st["total"] = total + st["done"]
    ctx.stage("dns", status="running")
    dnscheck.run_async(_dns_stream(ctx, checker, where, params, st))
    ctx.stage("dns", status="done")


async def _dns_stream(ctx: RunCtx, checker: dnscheck.DnsChecker, where: str, params: dict, st: dict) -> None:
    """Безперервний потік: щойно один запит завершився — стартує наступний.

    Раніше домени йшли пачками по BATCH і кожна пачка чекала найповільнішого (биті NS — до ~12 с),
    тож резолвер більшість часу простоював. Тепер результати пишуться в БД раз на ~1 с; зупинка перевіряється при кожному записі. Незаписані (в польоті) при зупинці
    просто перевіряться при продовженні.
    """
    import asyncio

    conn = ctx.conn
    n_workers = max(1, checker.concurrency)
    queue: asyncio.Queue = asyncio.Queue(maxsize=n_workers * 4)
    buf: list[tuple[int, dnscheck.DnsResult]] = []

    def flush() -> None:
        if not buf:
            return
        items = buf[:]
        buf.clear()
        write_dns(conn, ctx.id, items)
        for _, r in items:
            st["states"][r.state] = st["states"].get(r.state, 0) + 1
        st["done"] += len(items)
        ctx.save()

    async def producer() -> None:
        last_id = 0
        while True:
            rows = conn.execute(
                f"SELECT d.id, d.name FROM domains d WHERE {where} AND d.id > %(last)s ORDER BY d.id LIMIT {BATCH}",
                {**params, "last": last_id}).fetchall()
            if not rows:
                break
            last_id = rows[-1][0]
            for row in rows:
                await queue.put(row)
        for _ in range(n_workers):
            await queue.put(None)

    async def worker() -> None:
        while (item := await queue.get()) is not None:
            buf.append((item[0], await checker.check(item[1])))

    tasks = [asyncio.create_task(producer())] + [asyncio.create_task(worker()) for _ in range(n_workers)]
    everything = asyncio.gather(*tasks)
    try:
        while not everything.done():
            await asyncio.wait({everything}, timeout=1.0)
            flush()
            ctx.check_stop()
        everything.result()  # прокинути помилку producer/worker, якщо була
    except BaseException:
        everything.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        flush()  # зберегти вже отримані результати
        raise


def write_dns(conn: psycopg.Connection, run_id: int, items: list[tuple[int, dnscheck.DnsResult]]) -> None:
    with conn.transaction():
        conn.execute("CREATE TEMP TABLE tmp_dns (id bigint, state text, detail text) ON COMMIT DROP")
        with conn.cursor().copy("COPY tmp_dns FROM STDIN") as copy:
            for i, r in items:
                copy.write_row((i, r.state, r.detail))
        # історія переходів (без шуму від тимчасових ERROR)
        conn.execute("""
            INSERT INTO domain_events (domain_id, kind, from_state, to_state, run_id)
            SELECT d.id, 'dns', d.dns_state, t.state, %s FROM domains d JOIN tmp_dns t ON t.id = d.id
            WHERE d.dns_state IS NOT NULL AND d.dns_state <> t.state
              AND d.dns_state <> 'ERROR' AND t.state <> 'ERROR'""", (run_id,))
        conn.execute("""
            UPDATE domains d SET dns_state = t.state, dns_detail = t.detail, dns_checked_at = now(),
                   dns_changed_at = CASE WHEN d.dns_state IS DISTINCT FROM t.state THEN now() ELSE d.dns_changed_at END
            FROM tmp_dns t WHERE d.id = t.id""")


def stage_wildcards(ctx: RunCtx, checker: dnscheck.DnsChecker, s: dict) -> None:
    conn = ctx.conn
    stale = conn.execute("""
        SELECT DISTINCT d.suffix FROM domains d
        LEFT JOIN zone_state z ON z.suffix = d.suffix
        WHERE d.norm_status = 'OK' AND d.suffix IS NOT NULL
          AND (z.suffix IS NULL OR z.checked_at < now() - make_interval(hours => %s))""",
        (int(s["dns.wildcard_ttl_hours"]),)).fetchall()
    suffixes = [r[0] for r in stale]
    ctx.stage("dns", status="wildcards", wildcard_checked=len(suffixes))

    async def all_zones():
        import asyncio
        sem = asyncio.Semaphore(20)

        async def one(sfx):
            async with sem:
                return sfx, await dnscheck.detect_wildcard(checker, sfx)
        return await asyncio.gather(*(one(x) for x in suffixes))

    for sfx, (wild, detail) in dnscheck.run_async(all_zones()):
        conn.execute("""INSERT INTO zone_state (suffix, wildcard, detail, checked_at) VALUES (%s,%s,%s,now())
                        ON CONFLICT (suffix) DO UPDATE SET wildcard=EXCLUDED.wildcard, detail=EXCLUDED.detail,
                        checked_at=now()""", (sfx, wild, detail))
    wild = [r[0] for r in conn.execute("SELECT suffix FROM zone_state WHERE wildcard ORDER BY 1")]
    ctx.stage("dns", wildcard_zones=wild)


def stage_sources_dns(ctx: RunCtx, checker: dnscheck.DnsChecker) -> None:
    """IP і NS сайтів-джерел — для підказок «мережа видань»."""
    conn = ctx.conn
    srcs = conn.execute("""SELECT id, domain FROM sources WHERE dns_info IS NULL
                           OR (dns_info->>'checked_at')::timestamptz < now() - interval '7 days'""").fetchall()
    if not srcs:
        return
    import dns.rdatatype

    async def info(name):
        out = {}
        for rtype, key in ((dns.rdatatype.NS, "ns"), (dns.rdatatype.A, "a")):
            try:
                ans = await checker.resolver.resolve(name, rtype, raise_on_no_answer=False)
                out[key] = sorted(str(r).rstrip(".").lower() for r in (ans.rrset or []))
            except Exception:  # noqa: BLE001
                out[key] = []
        return out

    async def run_all():
        import asyncio
        return await asyncio.gather(*(info(d) for _, d in srcs))

    now = datetime.now(timezone.utc).isoformat()
    for (sid, _), inf in zip(srcs, dnscheck.run_async(run_all())):
        conn.execute("UPDATE sources SET dns_info=%s WHERE id=%s", (Jsonb({**inf, "checked_at": now}), sid))


# ---------- кандидати ----------

def stage_candidates(ctx: RunCtx) -> None:
    """dns_candidate за правилами зон (config/zones.yaml) + wildcard-зони."""
    conn = ctx.conn
    ctx.stage("candidates", status="running")
    zones.load.cache_clear()
    wild = {r[0] for r in conn.execute("SELECT suffix FROM zone_state WHERE wildcard")}
    suffixes = [r[0] for r in conn.execute(
        "SELECT DISTINCT suffix FROM domains WHERE norm_status='OK' AND dns_state IS NOT NULL")]
    groups: dict[tuple, list[str]] = {}
    for sfx in suffixes:
        if sfx in wild:
            continue
        groups.setdefault(tuple(zones.candidate_states(sfx)), []).append(sfx)
    with conn.transaction():
        for states, sfxs in groups.items():
            conn.execute("""UPDATE domains SET dns_candidate = (dns_state = ANY(%(st)s))
                            WHERE norm_status='OK' AND dns_state IS NOT NULL AND suffix = ANY(%(sf)s)
                              AND dns_candidate IS DISTINCT FROM (dns_state = ANY(%(st)s))""",
                         {"st": list(states), "sf": sfxs})
        if wild:
            # у wildcard-зонах DNS нічого не каже → усі домени зони йдуть далі (крім ще не перевірених)
            conn.execute("""UPDATE domains SET dns_candidate = TRUE
                            WHERE norm_status='OK' AND dns_state IS NOT NULL AND dns_state <> 'ERROR'
                              AND suffix = ANY(%s) AND dns_candidate IS NOT TRUE""", (list(wild),))
        conn.execute("UPDATE domains SET dns_candidate = NULL WHERE dns_candidate IS NOT NULL AND norm_status <> 'OK'")
    n = conn.execute("SELECT count(*) FROM domains WHERE dns_candidate").fetchone()[0]
    ctx.stage("candidates", status="done", candidates=n)


# ---------- доступність (M3) ----------

AVAIL_WAIT_MINUTES = 30    # якщо реєстр на паузі не довше — чекаємо й догортаємо в цьому ж прогоні
AVAIL_ROUNDS = 4


def wait_until(ctx: RunCtx, until: datetime) -> None:
    """Чекаємо кінця паузи реєстру; кнопка «Зупинити» працює й під час очікування."""
    while datetime.now(timezone.utc) < until:
        time.sleep(5)
        ctx.check_stop()


def stage_availability(ctx: RunCtx) -> None:
    """Перевірка «чи можна зареєструвати» для тих, хто пройшов префільтр (правила — config/availability.yaml)."""
    import asyncio

    from drophunter.availability import rules as arules
    from drophunter.availability import runner

    conn = ctx.conn
    arules.reload()
    sc, sc_args = scope_sql(ctx.params)
    names_only = (ctx.params.get("scope") or {}).get("kind") == "names"     # обрані вручну — перевіряємо завжди
    where = f"({runner.due_sql(bool(ctx.params.get('force_avail')), skip_paid=not names_only)}) AND {sc}"

    def due() -> list[tuple]:
        return [tuple(r) for r in conn.execute(
            f"SELECT d.id, d.name, d.suffix, d.dns_state FROM domains d WHERE {where} "
            # найцінніші — першими: якщо реєстр пригальмує, головне вже буде перевірено
            "ORDER BY d.score DESC NULLS LAST, d.max_dr DESC NULLS LAST, d.id",
            {"started": ctx.started_at, **sc_args}).fetchall()]

    rows = due()
    st = ctx.stats.setdefault("stages", {}).setdefault("avail", {})
    prog = runner.Progress(done=st.get("done", 0), states=dict(st.get("states") or {}))
    ctx.stage("avail", status="running", total=len(rows) + prog.done, done=prog.done)

    def on_flush(p: runner.Progress) -> None:
        st.update(done=p.done, total=p.total, deferred=p.deferred, states=p.states, groups=p.groups)
        ctx.save()
        ctx.check_stop()

    prog.total = prog.done
    max_wait = float(ctx.params.get("avail_wait_minutes", AVAIL_WAIT_MINUTES)) * 60
    for attempt in range(AVAIL_ROUNDS):
        if rows:
            asyncio.run(runner.check_rows(conn, rows, ctx.id, prog, on_flush))
        st.update(done=prog.done, total=prog.total, deferred=prog.deferred, states=prog.states, groups=prog.groups)
        if not prog.deferred or attempt == AVAIL_ROUNDS - 1:
            break
        # Реєстр поставив нас на паузу (ліміт запитів). Не кидаємо домени: чекаємо кінця паузи в цьому ж прогоні.
        untils = [datetime.fromisoformat(g["paused_until"]) for g in prog.groups.values()
                  if g.get("deferred") and g.get("paused_until")]
        until = max(untils) if untils else None
        if until is None or (until - datetime.now(timezone.utc)).total_seconds() > max_wait:
            break
        ctx.stage("avail", status="waiting", waiting_until=until.isoformat())
        wait_until(ctx, until)
        prog.total -= prog.deferred
        for g in prog.groups.values():
            g["total"] -= g.get("deferred", 0)
            g["deferred"], g["paused_until"] = 0, None
        prog.deferred = 0
        rows = due()
        ctx.stage("avail", status="running", waiting_until=None)
    st.update(done=prog.done, total=prog.total, deferred=prog.deferred, states=prog.states, groups=prog.groups)
    ctx.stage("avail", status="done", waiting_until=None)


# ---------- підсумок ----------

def stage_ahrefs(ctx: RunCtx, s: dict) -> bool:
    """Ahrefs Batch Analysis. Повертає True, якщо треба чекати підтвердження користувача."""
    conn = ctx.conn
    decision = ctx.params.get("ahrefs")          # None → спитати; "approve" / "skip"
    if decision == "skip":
        ctx.stage("ahrefs", status="skipped")
        return False
    key = ahrefs_conf.api_key(s)
    scope = scope_sql(ctx.params)
    rows = ahrefs_stage.due_rows(conn, s, scope)
    if not key:
        ctx.stage("ahrefs", status="no_key", due=len(rows))
        return False
    if not rows:
        ctx.stage("ahrefs", status="nothing", due=0)
        return False
    plan = ahrefs_stage.plan(conn, s, len(rows), scope)
    auto = float(s["schedule.ahrefs_auto_units"] or 0)
    if decision is None and ctx.params.get("scheduled") and plan["fit"] and 0 < plan["forecast"] <= auto:
        decision = "approve"                       # межа автопідтвердження — задана вами в Налаштуваннях
        ctx.stage("ahrefs", auto_approved=True)
    if decision != "approve":
        ctx.stage("ahrefs", status="confirm", plan=plan)
        return True
    rows = rows[:plan["fit"]]
    if not rows:
        ctx.stage("ahrefs", status="budget", plan=plan)
        return False
    ctx.stage("ahrefs", status="running", plan=plan, total=len(rows), done=0, units=0)

    def on_flush(p: ahrefs_stage.Progress) -> None:
        ctx.stats["stages"]["ahrefs"].update(p.as_dict())
        ctx.save(force=True)
        ctx.check_stop()

    try:
        p = ahrefs_stage.run(conn, rows, key, plan["budget"], ctx.id, on_flush)
        ctx.stage("ahrefs", status="done", **p.as_dict())
    except ahrefs_stage.AhrefsStop as e:
        ctx.stage("ahrefs", status="error", error=str(e))
    return False


DIFF_LIMIT = 30


def run_diff(conn: psycopg.Connection, run_id: int, started_at: datetime,
             scope: tuple[str, dict] | None = None) -> dict:
    """Що змінилось у цьому прогоні: хто помер, звільнився, потрапив у watchlist, кого перехопили, нові рекомендації.
    scope — лише домени, які брав цей прогін (мої сайти / джерело / ГЕО)."""
    sc, sc_args = scope or ("TRUE", {})
    prev = conn.execute("SELECT max(started_at) FROM runs WHERE id < %s AND status = 'done'", (run_id,)).fetchone()[0]
    base = {**sc_args, "run": run_id, "started": started_at,
            "prev": prev or datetime(1970, 1, 1, tzinfo=timezone.utc)}

    def lst(sql: str) -> dict:
        rows = conn.execute(f"SELECT * FROM ({sql}) x ORDER BY x.max_dr DESC NULLS LAST, x.name", base).fetchall()
        return {"n": len(rows), "items": [{"id": r[0], "name": r[1], "dr": float(r[2]) if r[2] is not None else None,
                                           "note": r[3] if len(r) > 3 else None} for r in rows[:DIFF_LIMIT]]}
    ev = """SELECT DISTINCT ON (d.id) d.id, d.name, d.max_dr, {note} FROM domain_events e JOIN domains d ON d.id = e.domain_id
            WHERE e.run_id = %(run)s AND {cond} AND """ + sc
    return {
        "since": prev.isoformat() if prev else None,
        "new_domains": conn.execute(f"""SELECT count(*) FROM domains d WHERE d.created_at >= %(prev)s
                                        AND d.created_at < %(started)s AND {sc}""", base).fetchone()[0],
        "died": lst(ev.format(note="e.to_state", cond="e.kind='dns' AND e.from_state='ALIVE' "
                                                     "AND e.to_state IN ('NXDOMAIN','NO_NS','SERVFAIL')")),
        "revived": lst(ev.format(note="e.from_state", cond="e.kind='dns' AND e.to_state='ALIVE' "
                                                         "AND e.from_state IN ('NXDOMAIN','NO_NS','SERVFAIL')")),
        "freed": lst(f"""SELECT d.id, d.name, d.max_dr, d.avail_status FROM domains d
                         WHERE d.avail_status IN ('AVAILABLE','PREMIUM') AND d.avail_changed_at >= %(started)s AND {sc}"""),
        "soon": lst(f"""SELECT d.id, d.name, d.max_dr, to_char(d.avail_expires_at, 'YYYY-MM-DD') FROM domains d
                        WHERE d.avail_status = 'SOON_FREE' AND d.avail_changed_at >= %(started)s AND {sc}"""),
        "intercepted": lst(ev.format(note="e.from_state", cond="e.kind='availability' AND e.to_state='TAKEN' "
                                                             "AND e.from_state IN ('AVAILABLE','PREMIUM','SOON_FREE')")),
        "recommended": lst(ev.format(note="(e.details->>'score')", cond="e.kind='score' AND e.to_state='recommended'")),
    }


FUNNEL = [
    ("universe", "Всесвіт (усі рядки)", "TRUE", None),
    ("ok", "Нормальні домени", "d.norm_status='OK'", "/domains?status=OK"),
    ("skipped", "Пропущено: великі сайти", "d.norm_status='SKIPPED'", "/domains?status=SKIPPED"),
    ("dns_checked", "Перевірено DNS", "d.norm_status='OK' AND d.dns_state IS NOT NULL AND d.dns_state <> 'ERROR'",
     "/domains?dns=checked"),
    ("dead", "Не працюють (NXDOMAIN / NO_NS / SERVFAIL)",
     "d.norm_status='OK' AND d.dns_state IN ('NXDOMAIN','NO_NS','SERVFAIL')", "/domains?dns=dead"),
    ("candidates", "Кандидати на «вільний»", "d.dns_candidate", "/domains?dns=candidate"),
    ("passed", "Пройшли префільтр", "d.prefilter_state='PASS'", "/domains?pf=PASS"),
    ("avail_checked", "Перевірено доступність", "d.prefilter_state='PASS' AND d.avail_status IS NOT NULL",
     "/domains?pf=PASS&avail=checked"),
    ("soon_free", "Скоро звільняться (watchlist)", "d.avail_status='SOON_FREE'", "/watchlist"),
    ("available", "Вільні для реєстрації", "d.avail_status IN ('AVAILABLE','PREMIUM')", "/domains?avail=free"),
    ("ahrefs", "З метриками Ahrefs", "d.avail_status IN ('AVAILABLE','PREMIUM') AND d.ah_fetched_at IS NOT NULL",
     "/results"),
    ("recommended", "Рекомендовано", "'recommended' = ANY(d.badges)", "/results?badge=recommended"),
]


def funnel(conn: psycopg.Connection, scope: tuple[str, dict] | None = None) -> list[dict]:
    """Воронка одним запитом. scope — лише домени цього прогону (мої сайти / джерело / ГЕО)."""
    sc, args = scope or ("TRUE", {})
    cols = ", ".join(f"count(*) FILTER (WHERE {cond})" for _, _, cond, _ in FUNNEL)
    vals = conn.execute(f"SELECT {cols} FROM domains d WHERE {sc}", args).fetchone()
    out = []
    for (key, label, _, link), n in zip(FUNNEL, vals):
        if key == "skipped" and not n:
            continue
        out.append({"key": key, "label": label, "n": n, **({"link": link} if link else {})})
    return out
