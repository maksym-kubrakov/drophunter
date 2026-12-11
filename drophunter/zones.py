"""Правила зон з config/zones.yaml."""
from functools import lru_cache

import yaml

from drophunter import config

DNS_STATES = ("ALIVE", "NXDOMAIN", "NO_NS", "SERVFAIL", "ERROR")
MEANINGS = ("alive", "candidate", "registered", "retry")


@lru_cache(maxsize=1)
def load() -> dict:
    path = config.CONFIG_DIR / "zones.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def dns_meaning(suffix: str | None, state: str) -> str:
    sem = load().get("dns_semantics", {})
    default = sem.get("default", {})
    zones = sem.get("zones") or {}
    # шукаємо найточніше правило: com.pl → pl
    if suffix:
        parts = suffix.split(".")
        for i in range(len(parts)):
            z = zones.get(".".join(parts[i:]))
            if z and state in z:
                return z[state]
    return default.get(state, "retry")


def candidate_states(suffix: str | None) -> list[str]:
    return [s for s in DNS_STATES if dns_meaning(suffix, s) == "candidate"]


def dns_controls() -> dict:
    c = load().get("dns_controls", {})
    return {"alive": list(c.get("alive") or []), "nxdomain_zones": list(c.get("nxdomain_zones") or [])}
