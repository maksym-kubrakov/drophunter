from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

AVAILABLE, TAKEN, SOON_FREE, PREMIUM, RESERVED, UNKNOWN = (
    "AVAILABLE", "TAKEN", "SOON_FREE", "PREMIUM", "RESERVED", "UNKNOWN")
STATUSES = (AVAILABLE, TAKEN, SOON_FREE, PREMIUM, RESERVED, UNKNOWN)


@dataclass
class Result:
    status: str
    source: str                      # хто відповів: verisign, nask_rdap, rdap:rdap.nic.tv, whois:whois.eu, dns
    detail: str = ""                 # пояснення українською
    registry_status: list[str] = field(default_factory=list)
    expires_at: datetime | None = None
    raw: str | None = None           # сира відповідь (для журналу)
    http_code: int | None = None
    # Додаткові сирі відповіді (напр. RDAP + підтвердження WHOIS)
    extra: list[tuple[str, str, int | None, str | None]] = field(default_factory=list)


class Deferred(Exception):
    """Сервіс на паузі (ліміт / запобіжник) — домен перевіримо пізніше, нічого не записуємо."""

    def __init__(self, service: str, until: datetime | None, reason: str = ""):
        super().__init__(f"{service} на паузі{' до ' + until.isoformat() if until else ''}: {reason}")
        self.service, self.until, self.reason = service, until, reason
