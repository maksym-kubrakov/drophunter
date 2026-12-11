"""Ліміти зовнішніх сервісів: token bucket + запобіжник (circuit breaker) зі станом у БД.

- token bucket: не частіше `rate` запитів/с, «залпом» до `burst`;
- семафор: не більше `concurrency` одночасних запитів;
- запобіжник: 429/503 → пауза на Retry-After (або cooldown, що подвоюється до max_cooldown);
  `trip_after` помилок поспіль → теж пауза. Стан (пауза до, лічильники) пишеться в service_state
  і переживає рестарт: після перезапуску пауза триває.
"""
from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from drophunter.availability import rules
from drophunter.availability.base import Deferred


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class TokenBucket:
    def __init__(self, rate: float, burst: float, clock=time.monotonic):
        self.rate, self.burst, self.clock = max(rate, 1e-6), max(burst, 1.0), clock
        self.tokens, self.t = self.burst, clock()
        self.lock = asyncio.Lock()

    def _refill(self) -> None:
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now

    async def acquire(self) -> None:
        async with self.lock:
            while True:
                self._refill()
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) / self.rate)


def parse_retry_after(value: str | None, now: datetime | None = None) -> float | None:
    """Retry-After: секунди або HTTP-дата → секунди."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0.0, (dt - (now or utcnow())).total_seconds())


class Service:
    """Один зовнішній сервіс (verisign, nask_rdap, rdap:rdap.nic.tv, whois:whois.eu ...)."""

    def __init__(self, name: str, kind: str, registry: "ServiceRegistry"):
        cfg = rules.service_cfg(kind)
        self.name, self.kind, self.cfg, self.registry = name, kind, cfg, registry
        self.bucket = TokenBucket(float(cfg["rate"]), float(cfg["burst"]))
        self.sem = asyncio.Semaphore(int(cfg["concurrency"]))
        st = registry.state(name)
        self.open_until: datetime | None = st.get("open_until")
        self.failures: int = st.get("failures") or 0
        self.cooldown: float = float(cfg["cooldown"])
        self.last_error: str | None = st.get("last_error")

    # ---- запобіжник ----
    def paused_for(self) -> float:
        if self.open_until is None:
            return 0.0
        return max(0.0, (self.open_until - utcnow()).total_seconds())

    def on_ok(self) -> None:
        changed = self.failures or self.open_until
        self.failures, self.open_until, self.cooldown = 0, None, float(self.cfg["cooldown"])
        self.registry.bump(self.name, requests=1, ok=True, persist=bool(changed),
                           open_until=None, failures=0)

    def on_throttle(self, retry_after: float | None, why: str) -> None:
        wait = retry_after if retry_after is not None else self.cooldown
        wait = min(max(wait, 1.0), float(self.cfg["max_cooldown"]))
        self.cooldown = min(self.cooldown * 2, float(self.cfg["max_cooldown"]))
        self.open_until = utcnow() + timedelta(seconds=wait)
        self.last_error = why
        self.registry.bump(self.name, requests=1, throttled=1, persist=True, open_until=self.open_until,
                           failures=self.failures, error=why)

    def on_fail(self, why: str) -> None:
        self.failures += 1
        self.last_error = why
        if self.failures >= int(self.cfg["trip_after"]):
            self.open_until = utcnow() + timedelta(seconds=self.cooldown)
            self.cooldown = min(self.cooldown * 2, float(self.cfg["max_cooldown"]))
        self.registry.bump(self.name, requests=1, persist=True, open_until=self.open_until,
                           failures=self.failures, error=why)

    @asynccontextmanager
    async def slot(self, max_wait: float):
        """Дочекатись дозволу на запит. Пауза довша за max_wait → Deferred (перевіримо пізніше)."""
        wait = self.paused_for()
        if wait > max_wait:
            raise Deferred(self.name, self.open_until, self.last_error or "")
        if wait:
            await asyncio.sleep(wait)
        async with self.sem:
            # за час очікування в черзі могла ввімкнутись пауза
            wait = self.paused_for()
            if wait > max_wait:
                raise Deferred(self.name, self.open_until, self.last_error or "")
            if wait:
                await asyncio.sleep(wait)
            await self.bucket.acquire()
            yield


class ServiceRegistry:
    """Набір сервісів одного процесу + синхронізація стану з таблицею service_state."""

    def __init__(self, conn=None):
        self.conn = conn
        self.services: dict[str, Service] = {}
        self._states: dict[str, dict] = {}
        self._pending: dict[str, dict] = {}
        if conn is not None:
            for row in conn.execute("SELECT service, open_until, failures, last_error FROM service_state"):
                self._states[row[0]] = {"open_until": row[1], "failures": row[2], "last_error": row[3]}

    def state(self, name: str) -> dict:
        return self._states.get(name, {})

    def get(self, name: str, kind: str) -> Service:
        if name not in self.services:
            self.services[name] = Service(name, kind, self)
        return self.services[name]

    def bump(self, name: str, requests: int = 0, throttled: int = 0, ok: bool = False, persist: bool = False,
             **state) -> None:
        p = self._pending.setdefault(name, {"requests": 0, "throttled": 0})
        p["requests"] += requests
        p["throttled"] += throttled
        if ok:
            p["ok"] = True
        if "error" in state:
            p["fail"] = True
        if persist:
            p.update({k: v for k, v in state.items()})
            p["persist"] = True
        if persist:
            self.flush()

    def flush(self) -> None:
        """Записати лічильники й стан у БД (викликається часто й дешево)."""
        if self.conn is None or not self._pending:
            self._pending.clear()
            return
        items, self._pending = self._pending, {}
        for name, p in items.items():
            self.conn.execute("""
                INSERT INTO service_state (service, requests_total, throttled_total, last_ok_at, last_fail_at,
                                           open_until, failures, last_error, updated_at)
                VALUES (%(s)s, %(r)s, %(t)s, CASE WHEN %(ok)s THEN now() END, CASE WHEN %(fail)s THEN now() END,
                        %(ou)s, %(f)s, %(e)s, now())
                ON CONFLICT (service) DO UPDATE SET
                  requests_total = service_state.requests_total + EXCLUDED.requests_total,
                  throttled_total = service_state.throttled_total + EXCLUDED.throttled_total,
                  last_ok_at = COALESCE(EXCLUDED.last_ok_at, service_state.last_ok_at),
                  last_fail_at = COALESCE(EXCLUDED.last_fail_at, service_state.last_fail_at),
                  open_until = CASE WHEN %(persist)s THEN EXCLUDED.open_until ELSE service_state.open_until END,
                  failures = CASE WHEN %(persist)s THEN EXCLUDED.failures ELSE service_state.failures END,
                  last_error = CASE WHEN %(persist)s AND EXCLUDED.last_error IS NOT NULL
                                    THEN EXCLUDED.last_error ELSE service_state.last_error END,
                  updated_at = now()""",
                {"s": name, "r": p["requests"], "t": p["throttled"], "ok": bool(p.get("ok")),
                 "fail": bool(p.get("fail")), "ou": p.get("open_until"), "f": p.get("failures") or 0,
                 "e": (p.get("error") or None) and str(p["error"])[:500], "persist": bool(p.get("persist"))})
