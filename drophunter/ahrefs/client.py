"""HTTP-клієнт Ahrefs. Окремий клас, щоб у тестах підмінити фейком (ні одного реального unit у тестах)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx

from drophunter.ahrefs import conf


@dataclass
class Reply:
    code: int
    text: str
    headers: dict

    def json(self):
        return json.loads(self.text)


class AhrefsHttp:
    """Справжній HTTP. post/get повертають Reply із заголовками в нижньому регістрі."""

    def __init__(self, key: str, timeout: float = 60.0):
        self.key = key
        self.timeout = timeout
        self._c: httpx.AsyncClient | None = None

    async def __aenter__(self):
        self._c = httpx.AsyncClient(timeout=self.timeout, headers={
            "Authorization": f"Bearer {self.key}", "Accept": "application/json",
            "User-Agent": "DropHunter/1.0"})
        return self

    async def __aexit__(self, *exc):
        if self._c:
            await self._c.aclose()

    async def post(self, url: str, body: dict) -> Reply:
        r = await self._c.post(url, json=body)
        return Reply(r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()})

    async def get(self, url: str) -> Reply:
        r = await self._c.get(url)
        return Reply(r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()})


HTTP_FACTORY = AhrefsHttp   # тести підмінюють


@dataclass
class BatchResult:
    rows: dict[str, dict] = field(default_factory=dict)   # домен → поля
    units: float = 0.0             # фактично списано (x-api-units-cost-total-actual)
    units_expected: float | None = None
    cache: str | None = None
    http: int = 0
    error: str | None = None


def request_body(names: list[str]) -> dict:
    c = conf.load()
    return {"select": conf.fields(),
            "targets": [{"url": n, "mode": c["mode"], "protocol": c["protocol"]} for n in names]}


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _host(url: str | None) -> str:
    u = (url or "").lower().split("://")[-1]
    return u.split("/")[0].removeprefix("www.").rstrip(".")


def parse_batch(names: list[str], reply: Reply) -> BatchResult:
    """Розібрати відповідь: targets[] у тому ж порядку, що й запит (звіряємо по url, якщо він є)."""
    h = reply.headers
    res = BatchResult(http=reply.code, cache=h.get("x-api-cache"),
                      units=_num(h.get("x-api-units-cost-total-actual")) or 0.0,
                      units_expected=_num(h.get("x-api-units-cost-total")))
    if reply.code != 200:
        try:
            msg = reply.json().get("error") or reply.text
        except ValueError:
            msg = reply.text
        res.error = f"HTTP {reply.code}: {str(msg)[:300]}"
        return res
    try:
        targets = reply.json().get("targets") or []
    except (ValueError, AttributeError):
        res.error = "Ahrefs повернув не-JSON"
        return res
    by_url = {_host(t.get("url")): t for t in targets if isinstance(t, dict) and t.get("url")}
    for i, name in enumerate(names):
        t = by_url.get(name)
        if t is None and len(targets) == len(names) and isinstance(targets[i], dict):
            t = targets[i]
        if t is not None:
            res.rows[name] = t
    return res
