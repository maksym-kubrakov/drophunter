"""Довідник IANA: RDAP-сервер і WHOIS-сервер для кожної зони. Кешується в таблиці settings."""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

from psycopg.types.json import Jsonb

log = logging.getLogger("drophunter.avail")

IANA_RDAP = "https://data.iana.org/rdap/dns.json"
IANA_WHOIS = "whois.iana.org"
RDAP_TTL = timedelta(days=7)
WHOIS_TTL = timedelta(days=30)


class Bootstrap:
    def __init__(self, conn, net):
        self.conn, self.net = conn, net
        self._rdap: dict[str, str] | None = None
        self._whois: dict[str, dict] = {}

    def _get(self, key: str):
        if self.conn is None:
            return None
        row = self.conn.execute("SELECT value FROM settings WHERE key=%s", (key,)).fetchone()
        return row[0] if row else None

    def _put(self, key: str, value) -> None:
        if self.conn is None:
            return
        self.conn.execute("""INSERT INTO settings (key, value, updated_at) VALUES (%s, %s, now())
                             ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()""",
                          (key, Jsonb(value)))

    async def rdap_base(self, tld: str) -> str | None:
        if self._rdap is None:
            cached = self._get("cache.iana_rdap")
            fresh = cached and datetime.fromisoformat(cached["fetched_at"]) > datetime.now(timezone.utc) - RDAP_TTL
            if fresh:
                self._rdap = cached["map"]
            else:
                try:
                    r = await self.net.get(IANA_RDAP)
                    data = r.json()
                    self._rdap = {t: urls[0] for tlds, urls in data["services"] for t in tlds if urls}
                    self._put("cache.iana_rdap", {"fetched_at": datetime.now(timezone.utc).isoformat(),
                                                  "map": self._rdap})
                except Exception as e:  # noqa: BLE001
                    log.warning("IANA RDAP bootstrap недоступний: %s", e)
                    self._rdap = (cached or {}).get("map") or {}
        base = self._rdap.get(tld.lower())
        if base and not base.endswith("/"):
            base += "/"
        return base

    async def whois_server(self, tld: str) -> str | None:
        tld = tld.lower()
        if not self._whois:
            self._whois = self._get("cache.iana_whois") or {}
        hit = self._whois.get(tld)
        if hit and datetime.fromisoformat(hit["at"]) > datetime.now(timezone.utc) - WHOIS_TTL:
            return hit["server"] or None
        try:
            text = await self.net.whois(IANA_WHOIS, tld)
            m = re.search(r"^whois:\s*(\S+)", text, re.I | re.M)
            server = m.group(1) if m else ""
        except Exception as e:  # noqa: BLE001
            log.warning("IANA WHOIS для .%s недоступний: %s", tld, e)
            return (hit or {}).get("server") or None
        self._whois[tld] = {"server": server, "at": datetime.now(timezone.utc).isoformat()}
        self._put("cache.iana_whois", self._whois)
        return server or None
