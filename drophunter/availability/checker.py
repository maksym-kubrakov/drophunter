"""Перевірка одного домену: правило зони → RDAP / WHOIS → статус з поясненням.

AVAILABLE ставиться лише коли реєстр зони прямо сказав «не зареєстрований»
(RDAP 404 від сервера реєстру, за потреби підтверджений WHOIS; або WHOIS-патерн «вільний» цієї зони).
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from urllib.parse import urlparse

from drophunter.availability import rules
from drophunter.availability.base import (AVAILABLE, PREMIUM, RESERVED, SOON_FREE, TAKEN, UNKNOWN, Deferred,
                                          Result)
from drophunter.availability.limiter import ServiceRegistry, parse_retry_after
from drophunter.availability.net import human_statuses, rdap_summary, whois_expiry, whois_statuses

log = logging.getLogger("drophunter.avail")

RAW_LIMIT = 20_000
SPECIAL_SERVICES = ("verisign", "nask_rdap")
THROTTLE_TEXT = ("limit exceeded", "too many requests", "query rate", "quota exceeded", "try again later",
                 "rate limit", "excessive querying")


class Checker:
    def __init__(self, net, registry: ServiceRegistry, bootstrap, max_wait: float = 60.0, attempts: int = 3):
        self.net, self.registry, self.bootstrap = net, registry, bootstrap
        self.max_wait, self.attempts = max_wait, attempts

    # ---------- головне ----------
    async def check(self, name: str, suffix: str | None, dns_state: str | None = None) -> Result:
        rule = rules.zone_rule(suffix)
        tld = (suffix or name).rsplit(".", 1)[-1]
        if dns_state == "NO_NS" and rule.no_ns_registered:
            return Result(rule.no_ns_registered, "dns", "DNS: домен є в зоні (NO_NS) — реєстр не питаємо")
        if rule.method == "none":
            return Result(UNKNOWN, "none", f"Для зони .{suffix} немає надійного джерела (налаштування)")
        if rule.method == "whois":
            server = rule.server or await self.bootstrap.whois_server(tld)
            if not server:
                return Result(UNKNOWN, "none", f"Невідомий WHOIS-сервер для .{tld}")
            return await self._by_whois(name, server, rule)

        base = rule.url or await self.bootstrap.rdap_base(tld)
        if not base:
            if rule.whois_patterns:
                server = await self.bootstrap.whois_server(tld)
                if server:
                    return await self._by_whois(name, server, rule)
            return Result(UNKNOWN, "none",
                          f"Зона .{suffix} не має RDAP і перевірених WHOIS-правил — додайте правило в "
                          "config/availability.yaml")
        return await self._by_rdap(name, suffix, dns_state, rule, base)

    # ---------- RDAP ----------
    async def _by_rdap(self, name, suffix, dns_state, rule, base) -> Result:
        host = urlparse(base).hostname or base
        svc_name = rule.service or f"rdap:{host}"
        kind = rule.service if rule.service in SPECIAL_SERVICES else "rdap"
        svc = self.registry.get(svc_name, kind)
        url = f"{base}domain/{name}"
        reply, err = await self._http(svc, url)
        if reply is None:
            return Result(UNKNOWN, svc_name, f"Сервіс не відповів: {err}")
        raw = reply.text[:RAW_LIMIT]
        if reply.code == 404:
            return await self._confirm_free(name, suffix, rule, svc_name, raw)
        if reply.code != 200:
            return Result(UNKNOWN, svc_name, f"Неочікувана відповідь HTTP {reply.code}", raw=raw, http_code=reply.code)
        try:
            data = reply.json()
        except ValueError:
            return Result(UNKNOWN, svc_name, "RDAP повернув не-JSON", raw=raw, http_code=200)
        statuses, expires = rdap_summary(data)
        return self._registered(name, dns_state, rule, svc_name, statuses, expires, raw, 200)

    def _registered(self, name, dns_state, rule, source, statuses, expires, raw, code) -> Result:
        """Домен зареєстрований: TAKEN або SOON_FREE."""
        soon = rules.soon_free_statuses()
        human = human_statuses(statuses)
        norm = {s.replace(" ", "") for s in statuses}
        if norm & soon:
            return Result(SOON_FREE, source, f"Зареєстрований, але звільняється: {human or ', '.join(statuses)}",
                          statuses, expires, raw, code)
        if expires and expires < datetime.now(timezone.utc):
            return Result(SOON_FREE, source, f"Термін реєстрації минув {expires:%Y-%m-%d}", statuses, expires, raw, code)
        if dns_state == "NXDOMAIN" and rule.nxdomain_registered:
            days_left = (expires - datetime.now(timezone.utc)).days if expires else None
            window = rule.nxdomain_window_days
            if window is None or days_left is None or days_left <= int(window):
                exp = f", оплачений до {expires:%Y-%m-%d} (ще {days_left} дн.)" if expires else ""
                return Result(rule.nxdomain_registered, source,
                              f"Зареєстрований, але знятий з DNS — ймовірно, не продовжать{exp}",
                              statuses, expires, raw, code)
            return Result(TAKEN, source,
                          f"Зареєстрований, без DNS, але оплачений до {expires:%Y-%m-%d} (ще {days_left} дн.) — "
                          f"у watchlist потрапить за {window} дн. до кінця терміну",
                          statuses, expires, raw, code)
        detail = "Зареєстрований" + (f" ({human})" if human else "")
        if expires:
            detail += f", до {expires:%Y-%m-%d}"
        return Result(TAKEN, source, detail, statuses, expires, raw, code)

    async def _confirm_free(self, name, suffix, rule, svc_name, rdap_raw) -> Result:
        server = rule.confirm_free_whois
        tld = (suffix or name).rsplit(".", 1)[-1]
        if server == "auto":
            server = await self.bootstrap.whois_server(tld)
        if not server:
            return self._premium(Result(AVAILABLE, svc_name, "Реєстр (RDAP): домен не зареєстрований",
                                        raw=rdap_raw, http_code=404), name, suffix, rule)
        text, err = await self._whois(server, name)
        rdap_note = (svc_name, "404", 404, rdap_raw)
        if text is None:
            return Result(UNKNOWN, svc_name,
                          f"RDAP: не зареєстрований, але WHOIS {server} для підтвердження не відповів ({err})",
                          raw=rdap_raw, http_code=404)
        patterns = rule.whois_patterns or rules.generic_whois_patterns()
        src = f"{svc_name}+whois:{server}"
        extra = rules.unknown_lines(text, rule.whois_free_only) if rule.whois_free_only else []
        if rules.match_any(text, patterns.get("reserved")):
            line = rules.matched_line(text, patterns.get("reserved"))
            r = Result(RESERVED, src, "RDAP «не знайдено», але WHOIS реєстру каже, що зареєструвати не можна"
                       + (f": «{line}»" if line else ""), raw=text[:RAW_LIMIT], http_code=None)
        elif rules.match_any(text, patterns.get("free")) and extra:
            r = Result(UNKNOWN, src, f"WHOIS каже «не зареєстрований», але має приписку «{extra[0]}» — "
                       "перевірте вручну в реєстратора", raw=text[:RAW_LIMIT])
        elif rules.match_any(text, patterns.get("free")):
            r = self._premium(Result(AVAILABLE, src, "Реєстр: не зареєстрований (RDAP 404 + WHOIS)",
                                     raw=text[:RAW_LIMIT]), name, suffix, rule)
        elif rules.match_any(text, patterns.get("taken")):
            r = Result(UNKNOWN, src, "Суперечність: RDAP «не знайдено», а WHOIS показує реєстрацію",
                       whois_statuses(text), whois_expiry(text), text[:RAW_LIMIT])
        else:
            r = Result(UNKNOWN, src, "RDAP «не знайдено», але відповідь WHOIS не розпізнано — перевірте вручну",
                       raw=text[:RAW_LIMIT])
        r.extra.append(rdap_note)
        return r

    # ---------- WHOIS ----------
    async def _by_whois(self, name, server, rule) -> Result:
        text, err = await self._whois(server, name)
        src = f"whois:{server}"
        if text is None:
            return Result(UNKNOWN, src, f"WHOIS не відповів: {err}")
        status, detail = classify_whois(text, rule.whois_patterns, rule.whois_free_only)
        r = Result(status, src, detail, whois_statuses(text), whois_expiry(text), text[:RAW_LIMIT])
        if status == AVAILABLE:
            r = self._premium(r, name, rule.zone, rule)
        return r

    # ---------- преміум ----------
    @staticmethod
    def _premium(r: Result, name: str, suffix: str | None, rule) -> Result:
        if r.status != AVAILABLE or not rule.premium_max_len:
            return r
        label = name[: -(len(suffix) + 1)] if suffix and name.endswith("." + suffix) else name.split(".")[0]
        if len(label) <= int(rule.premium_max_len):
            r.status = PREMIUM
            r.detail += f" · коротка назва ({len(label)} симв.) — у цій зоні зазвичай преміум-ціна, перевірте у реєстратора"
        return r

    # ---------- транспорт з лімітами ----------
    async def _http(self, svc, url):
        err = None
        for _ in range(self.attempts):
            async with svc.slot(self.max_wait):
                try:
                    reply = await self.net.get(url)
                except Exception as e:  # noqa: BLE001 — таймаут, DNS, TLS ...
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

    async def _whois(self, server: str, name: str):
        svc = self.registry.get(f"whois:{server}", "whois")
        err = None
        for _ in range(self.attempts):
            async with svc.slot(self.max_wait):
                try:
                    text = await self.net.whois(server, name)
                except Exception as e:  # noqa: BLE001
                    err = f"{type(e).__name__}: {e}"[:200]
                    svc.on_fail(err)
                    continue
            low = text.lower()
            # фрази про ліміт шукаємо лише в коротких відповідях (у довгих це юридичні дисклеймери)
            if not text.strip() or (len(text) < 600 and any(t in low for t in THROTTLE_TEXT)):
                err = "ліміт WHOIS або порожня відповідь"
                svc.on_throttle(None, err)
                continue
            svc.on_ok()
            return text, None
        return None, err


def classify_whois(text: str, patterns: dict, free_only=None) -> tuple[str, str]:
    """Статус за перевіреними патернами зони. Порядок: зарезервований → звільняється → вільний → зайнятий."""
    if rules.match_any(text, patterns.get("reserved")):
        line = rules.matched_line(text, patterns.get("reserved"))
        return RESERVED, "WHOIS реєстру: зареєструвати не можна" + (f" — «{line}»" if line else "")
    if rules.match_any(text, patterns.get("soon_free")):
        return SOON_FREE, "WHOIS реєстру: звільняється (" + ", ".join(whois_statuses(text)) + ")"
    if rules.match_any(text, patterns.get("free")):
        extra = rules.unknown_lines(text, free_only) if free_only else []
        if extra:
            return UNKNOWN, f"WHOIS каже «не зареєстрований», але має приписку «{extra[0]}» — перевірте вручну"
        return AVAILABLE, "WHOIS реєстру: не зареєстрований"
    if rules.match_any(text, patterns.get("taken")):
        st = whois_statuses(text)
        hold = [s for s in st if "hold" in s]
        return TAKEN, "WHOIS реєстру: зареєстрований" + (f" ({', '.join(hold)} — знятий з DNS)" if hold else "")
    return UNKNOWN, "Відповідь WHOIS не розпізнано — перевірте вручну"
