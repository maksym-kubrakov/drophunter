"""Мережа: RDAP (HTTPS) і WHOIS (TCP 43). Окремим класом, щоб у тестах підмінити фейком."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import datetime

import httpx

UA = "DropHunter/1.0 (domain availability checker; low volume)"


@dataclass
class HttpReply:
    code: int
    text: str
    headers: dict

    def json(self):
        return json.loads(self.text)


class Net:
    def __init__(self, timeout: float = 20.0):
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self):
        self._client = httpx.AsyncClient(timeout=self.timeout, follow_redirects=True,
                                         headers={"User-Agent": UA, "Accept": "application/rdap+json, application/json"})
        return self

    async def __aexit__(self, *exc):
        if self._client:
            await self._client.aclose()

    async def get(self, url: str, headers: dict | None = None) -> HttpReply:
        assert self._client is not None, "використовуйте `async with Net()`"
        r = await self._client.get(url, headers=headers)
        return HttpReply(r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()})

    async def whois(self, server: str, query: str) -> str:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), self.timeout)
        try:
            writer.write((query + "\r\n").encode("utf-8"))
            await writer.drain()
            chunks = []
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), self.timeout)
                if not chunk:
                    break
                chunks.append(chunk)
                if sum(map(len, chunks)) > 512_000:
                    break
            return b"".join(chunks).decode("utf-8", errors="replace")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


# ---------- розбір RDAP ----------

def rdap_summary(data: dict) -> tuple[list[str], datetime | None]:
    """status[] (у нижньому регістрі) і дата експайру з RDAP-відповіді."""
    statuses = [str(s).strip().lower() for s in (data.get("status") or [])]
    expires = None
    for e in data.get("events") or []:
        if str(e.get("eventAction", "")).lower() == "expiration" and e.get("eventDate"):
            expires = parse_dt(e["eventDate"])
    return statuses, expires


def parse_dt(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


STATUS_UA = {
    "client hold": "client hold — реєстратор зняв домен з DNS (часто: не оплачений)",
    "server hold": "server hold — реєстр зняв домен з DNS",
    "redemption period": "redemption period — після експайру, власник ще може відновити",
    "pending delete": "pending delete — буде видалений найближчими днями",
    "pending restore": "pending restore — власник відновлює домен",
    "inactive": "inactive — без NS",
}


def human_statuses(statuses: list[str]) -> str:
    keys = [s for s in statuses if s in STATUS_UA]
    return "; ".join(STATUS_UA[s] for s in keys)


def whois_expiry(text: str) -> datetime | None:
    import re
    m = re.search(r"^(?:registry expiry date|expiry date|expiration date|paid-till|renewal date)\s*:\s*(\S+)",
                  text, re.I | re.M)
    return parse_dt(m.group(1)) if m else None


def whois_statuses(text: str) -> list[str]:
    import re
    out = []
    for m in re.finditer(r"^domain status:\s*(\S+)", text, re.I | re.M):
        # clientHold → client hold (як у RDAP)
        out.append(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", m.group(1)).lower())
    return out
