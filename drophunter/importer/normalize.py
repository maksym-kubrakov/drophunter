"""Нормалізація сирих рядків з вигрузок до registrable domain.

Результат завжди один із:
  OK        — нормальний домен, який теоретично можна купити;
  INVALID   — сміття, не домен (битий рядок, невідома зона, ...);
  EXCLUDED  — домен, але купити неможливо (державна зона, приватний суфікс).
Нічого не викидаємо: INVALID/EXCLUDED теж зберігаються з причиною.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

import idna
import yaml
from publicsuffixlist import PublicSuffixList

from drophunter import config

OK, INVALID, EXCLUDED = "OK", "INVALID", "EXCLUDED"

_PSL_ICANN = PublicSuffixList(only_icann=True, accept_unknown=False)
_PSL_ALL = PublicSuffixList(only_icann=False, accept_unknown=False)

_LDH_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HOST_LABEL = re.compile(r"^[a-z0-9_-]{1,63}$")  # у субдоменах трапляється "_"
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_GARBAGE_CHARS = set(" \t[](){}<>@\\|\"'`,;!?#$%^&*=+~")


@dataclass(frozen=True)
class Norm:
    name: str                 # punycode registrable (або очищений сирий рядок для INVALID)
    status: str               # OK / INVALID / EXCLUDED
    reason: str | None = None
    suffix: str | None = None  # публічний суфікс = «зона» (pl, com.pl, co.uk ...)
    unicode_name: str | None = None  # для IDN: людська форма

    @property
    def tld(self) -> str | None:
        return self.suffix.rsplit(".", 1)[-1] if self.suffix else None


@lru_cache(maxsize=1)
def rules() -> dict:
    path = config.CONFIG_DIR / "normalize.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
    return {
        "excluded_tlds": set(data.get("excluded_tlds") or []),
        "excluded_suffix_labels": set(data.get("excluded_suffix_labels") or []),
        "excluded_suffixes": set(data.get("excluded_suffixes") or []),
        "excluded_domains": set(data.get("excluded_domains") or []),
        "false_domains": set(data.get("false_domains") or []),
    }


def _invalid(raw: str, reason: str) -> Norm:
    return Norm(name=raw[:253], status=INVALID, reason=reason)


def _to_ascii(host: str) -> str:
    """IDN → punycode помітково. Кидає ValueError з людським поясненням."""
    if not host.isascii():
        try:
            host = idna.uts46_remap(host, std3_rules=False, transitional=False)
        except idna.IDNAError as e:
            raise ValueError(f"IDN не конвертується: {e}") from None
    labels = host.split(".")
    out = []
    for label in labels:
        if not label:
            raise ValueError("порожня мітка (дві крапки поспіль)")
        if not label.isascii():
            try:
                label = idna.alabel(label).decode("ascii")
            except (idna.IDNAError, UnicodeError) as e:
                raise ValueError(f"IDN не конвертується: {e}") from None
        if len(label) > 63:
            raise ValueError("мітка довша за 63 символи")
        if not _HOST_LABEL.match(label):
            raise ValueError("недопустимі символи")
        out.append(label)
    result = ".".join(out)
    if len(result) > 253:
        raise ValueError("домен довший за 253 символи")
    return result


def normalize(raw: str) -> Norm:
    s = (raw or "").strip().strip('"').strip().lower()
    if not s:
        return _invalid(s, "порожній рядок")
    if "�" in s:
        return _invalid(s, "битий символ (�) — проблема кодування")
    if "://" in s and not any(c in s for c in "[]() "):
        host = urlsplit(s).hostname or ""
        if not host:
            return _invalid(s, "URL без домену")
        s = host
    if any(c in _GARBAGE_CHARS for c in s) or "/" in s or ":" in s:
        return _invalid(s, "не схоже на домен (зайві символи)")
    s = s.rstrip(".")
    if _IP.match(s):
        return _invalid(s, "IP-адреса, а не домен")
    if s.startswith("*."):
        s = s[2:]
    if "." not in s:
        return _invalid(s, "немає доменної зони")
    try:
        host = _to_ascii(s)
    except ValueError as e:
        return _invalid(s, str(e))

    icann_suffix = _PSL_ICANN.publicsuffix(host)
    if icann_suffix is None:
        return _invalid(host, "невідома доменна зона")
    registrable = _PSL_ICANN.privatesuffix(host)
    if registrable is None:
        return _invalid(host, "це доменна зона, а не домен")
    r = rules()

    full_suffix = _PSL_ALL.publicsuffix(host)
    if full_suffix and full_suffix != icann_suffix:
        if host == full_suffix:
            # сам домен — платформа субдоменів (blogspot.com, github.io ...): точно зайнятий
            return Norm(name=host, status=EXCLUDED, suffix=icann_suffix,
                        reason=f"платформа субдоменів ({host}) — зайнята")
        name = _PSL_ALL.privatesuffix(host) or host
        return Norm(name=name, status=EXCLUDED, suffix=icann_suffix,
                    reason=f"субдомен платформи {full_suffix} — не продається")

    first_label = registrable[: -len(icann_suffix) - 1]
    if not _LDH_LABEL.match(first_label):
        return _invalid(registrable, "недопустимі символи в назві домену")

    unicode_name = None
    if "xn--" in registrable:
        try:
            unicode_name = idna.decode(registrable)
        except (idna.IDNAError, UnicodeError):
            return _invalid(registrable, "некоректний punycode")

    if registrable in r["false_domains"]:
        return Norm(name=registrable, status=INVALID, suffix=icann_suffix,
                    reason="не домен (відомий хибний збіг, див. config/normalize.yaml)")

    suffix_labels = icann_suffix.split(".")
    tld = suffix_labels[-1]
    if (tld in r["excluded_tlds"]
            or icann_suffix in r["excluded_suffixes"]
            or any(lbl in r["excluded_suffix_labels"] for lbl in suffix_labels[:-1])):
        return Norm(name=registrable, status=EXCLUDED, suffix=icann_suffix,
                    unicode_name=unicode_name, reason=f"державна/службова зона ({icann_suffix})")
    if registrable in r["excluded_domains"]:
        return Norm(name=registrable, status=EXCLUDED, suffix=icann_suffix,
                    unicode_name=unicode_name, reason="службовий домен (config/normalize.yaml)")

    return Norm(name=registrable, status=OK, suffix=icann_suffix, unicode_name=unicode_name)
