"""DNS-етап: NS-запит для кожного домену через локальний рекурсивний резолвер (Unbound).

Статуси:
  ALIVE     — є NS-записи
  NXDOMAIN  — домену немає в зоні (кандидат на «вільний»)
  NO_NS     — відповідь NOERROR, але без NS (домен є в зоні)
  SERVFAIL  — резолвер не зміг отримати відповідь (зазвичай: делегований, але NS биті)
  ERROR     — таймаут/мережева помилка (повторимо наступного разу)
"""
from __future__ import annotations

import asyncio
import logging
import random
import socket
import string
import time
from dataclasses import dataclass

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver

log = logging.getLogger("drophunter.dns")


@dataclass
class DnsResult:
    state: str
    detail: str | None = None


def resolve_host(host: str) -> str:
    """Ім'я резолвера (напр. 'unbound' у docker-compose) → IP."""
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        return socket.gethostbyname(host)


class DnsChecker:
    def __init__(self, nameserver: str, port: int = 53, timeout: float = 4.0, attempts: int = 3,
                 concurrency: int = 200):
        self.resolver = dns.asyncresolver.Resolver(configure=False)
        self.resolver.nameservers = [resolve_host(nameserver)]
        self.resolver.port = port
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        self.resolver.retry_servfail = False
        self.resolver.cache = None
        self.attempts = attempts
        self.concurrency = concurrency
        self._sem: asyncio.Semaphore | None = None
        self._sem_loop = None

    @property
    def sem(self) -> asyncio.Semaphore:
        # кожен run_async() — новий event loop, а семафор прив'язується до циклу
        loop = asyncio.get_running_loop()
        if self._sem is None or self._sem_loop is not loop:
            self._sem = asyncio.Semaphore(self.concurrency)
            self._sem_loop = loop
        return self._sem

    async def check(self, name: str) -> DnsResult:
        last = DnsResult("ERROR", "no attempts")
        async with self.sem:
            for attempt in range(self.attempts):
                last = await self._once(name)
                # SERVFAIL і ERROR перепитуємо: часто це тимчасово
                if last.state not in ("SERVFAIL", "ERROR"):
                    return last
                await asyncio.sleep(0.3 * (attempt + 1))
        return last

    async def _once(self, name: str) -> DnsResult:
        try:
            ans = await self.resolver.resolve(name, dns.rdatatype.NS, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return DnsResult("NXDOMAIN")
        except dns.resolver.NoNameservers as e:
            return DnsResult("SERVFAIL", "резолвер не отримав відповіді від NS домену")
        except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            return DnsResult("ERROR", "timeout")
        except dns.resolver.NoAnswer:
            return DnsResult("NO_NS")
        except Exception as e:  # noqa: BLE001
            return DnsResult("ERROR", f"{type(e).__name__}: {e}"[:200])
        if ans.rrset is None:
            return DnsResult("NO_NS")
        ns = sorted(str(r.target).rstrip(".").lower() for r in ans.rrset)
        return DnsResult("ALIVE", ",".join(ns)[:300])

    async def check_many(self, names: list[str]) -> dict[str, DnsResult]:
        results = await asyncio.gather(*(self.check(n) for n in names))
        return dict(zip(names, results))


def random_label(n: int = 16) -> str:
    return "zzqx-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


@dataclass
class ControlReport:
    ok: bool
    lines: list[str]


async def run_controls(checker: DnsChecker, alive: list[str], nxdomain_zones: list[str]) -> ControlReport:
    """Контрольні домени: відомі живі мають бути ALIVE, випадкові — NXDOMAIN."""
    lines, ok = [], True
    for d in alive:
        r = await checker.check(d)
        good = r.state == "ALIVE"
        ok &= good
        lines.append(f"{'✓' if good else '✗'} {d}: {r.state} (очікується ALIVE)")
    for z in nxdomain_zones:
        d = f"{random_label()}.{z}"
        r = await checker.check(d)
        good = r.state == "NXDOMAIN"
        ok &= good
        lines.append(f"{'✓' if good else '✗'} {d}: {r.state} (очікується NXDOMAIN)")
    return ControlReport(ok, lines)


async def detect_wildcard(checker: DnsChecker, suffix: str) -> tuple[bool, str]:
    """Зона «wildcard», якщо випадкова назва в ній НЕ дає NXDOMAIN (двічі поспіль)."""
    states = []
    for _ in range(2):
        r = await checker.check(f"{random_label()}.{suffix}")
        states.append(r.state)
        if r.state == "NXDOMAIN":
            return False, r.state
    if all(s == "ERROR" for s in states):
        return False, "ERROR (невідомо)"
    return True, ",".join(states)


def run_async(coro):
    t = time.monotonic()
    try:
        return asyncio.run(coro)
    finally:
        log.debug("async block took %.1fs", time.monotonic() - t)


class ControlsFailed(RuntimeError):
    pass
