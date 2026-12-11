"""Модель даних. Колонки для наступних етапів (DNS, availability, Ahrefs, Wayback, скор)
додаються міграціями відповідних етапів."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (BigInteger, text, Boolean, DateTime, ForeignKey, Index, Integer, Numeric,
                        String, Text, func)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def now_col():
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = now_col()
    role: Mapped[str] = mapped_column(String(16), default="member", server_default="member")  # admin / member
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    display_name: Mapped[str | None] = mapped_column(String(64))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UserSource(Base):
    """Чиї це сайти-джерела: хто їх завантажував (один сайт може бути в кількох людей)."""
    __tablename__ = "user_sources"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True, index=True)
    added_at: Mapped[datetime] = now_col()


class UserDomain(Base):
    """Особистий статус і нотатка користувача щодо домену («В роботі», «Куплено»…)."""
    __tablename__ = "user_domains"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), primary_key=True, index=True)
    status: Mapped[str | None] = mapped_column(String(32))
    status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    note: Mapped[str | None] = mapped_column(Text)


class PopularDomain(Base):
    """Рейтинг найпопулярніших сайтів (Tranco) — такі домени не перевіряємо."""
    __tablename__ = "popular_domains"
    name: Mapped[str] = mapped_column(String(300), primary_key=True)
    rank: Mapped[int] = mapped_column(Integer, index=True)


class SourceGroup(Base):
    """Мережа видань (напр. Polska Press) — для детекту «шаблонних» посилань."""
    __tablename__ = "source_groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = now_col()


class Source(Base):
    """Сайт-джерело (новинний/медійний), з якого вивантажено Linked domains."""
    __tablename__ = "sources"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    geo: Mapped[str | None] = mapped_column(String(64), index=True)  # «PL» або кілька: «IT,PL»
    group_id: Mapped[int | None] = mapped_column(ForeignKey("source_groups.id", ondelete="SET NULL"))
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true")
    notes: Mapped[str | None] = mapped_column(Text)
    last_export_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # IP/NS сайту-джерела — щоб підказати мережі видань
    dns_info: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = now_col()

    group: Mapped[SourceGroup | None] = relationship()


class Upload(Base):
    """Один завантажений CSV-файл."""
    __tablename__ = "uploads"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    filename: Mapped[str] = mapped_column(Text)
    stored_path: Mapped[str] = mapped_column(Text)
    file_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    source_domain: Mapped[str | None] = mapped_column(String(253))  # з імені файлу, можна змінити
    geo: Mapped[str | None] = mapped_column(String(64))
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id", ondelete="SET NULL"), index=True)
    export_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    export_mode: Mapped[str | None] = mapped_column(String(32))
    # analyzing → ready → importing → imported ; failed
    status: Mapped[str] = mapped_column(String(16), default="analyzing", index=True)
    error: Mapped[str | None] = mapped_column(Text)
    stats: Mapped[dict | None] = mapped_column(JSONB)  # прев'ю: к-сть рядків, нових доменів, зони ...
    created_at: Mapped[datetime] = now_col()
    imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    source: Mapped[Source | None] = relationship()


class Domain(Base):
    """Всесвіт доменів: все, що колись траплялось у вигрузках (включно зі сміттям)."""
    __tablename__ = "domains"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    name: Mapped[str] = mapped_column(String(300), unique=True)  # punycode
    unicode_name: Mapped[str | None] = mapped_column(String(300))
    suffix: Mapped[str | None] = mapped_column(String(64), index=True)  # зона: pl, com.pl, co.uk
    tld: Mapped[str | None] = mapped_column(String(64), index=True)
    norm_status: Mapped[str] = mapped_column(String(16), index=True)  # OK / INVALID / EXCLUDED
    norm_reason: Mapped[str | None] = mapped_column(Text)
    max_dr: Mapped[float | None] = mapped_column(Numeric(5, 1))  # макс. DR з CSV по всіх джерелах
    sources_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    first_upload_id: Mapped[int | None] = mapped_column(ForeignKey("uploads.id", ondelete="SET NULL"))
    # --- M2: DNS ---
    dns_state: Mapped[str | None] = mapped_column(String(16), index=True)
    dns_detail: Mapped[str | None] = mapped_column(Text)
    dns_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    dns_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # кандидат на «вільний» за правилами зони (config/zones.yaml) або зона wildcard
    dns_candidate: Mapped[bool | None] = mapped_column(Boolean, index=True)
    # --- M2: префільтр ---
    prefilter_state: Mapped[str | None] = mapped_column(String(8), index=True)  # PASS / FAIL / BIN
    prefilter_reasons: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    prefilter_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # --- M3: доступність (availability) ---
    # AVAILABLE / TAKEN / SOON_FREE / PREMIUM / RESERVED / UNKNOWN
    avail_status: Mapped[str | None] = mapped_column(String(16), index=True)
    avail_source: Mapped[str | None] = mapped_column(String(64))  # хто відповів: verisign, nask_rdap, whois:whois.nic.io ...
    avail_detail: Mapped[str | None] = mapped_column(Text)        # пояснення людською мовою
    avail_registry_status: Mapped[list[str] | None] = mapped_column(ARRAY(Text))  # status[] з RDAP/WHOIS
    avail_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    avail_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    avail_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # --- Ahrefs (M4): останні метрики, кеш 30 днів; повна історія — у ahrefs_snapshots ---
    ah_dr: Mapped[float | None] = mapped_column(Numeric(5, 1))
    ah_refdomains: Mapped[int | None] = mapped_column(Integer)
    ah_refdomains_dofollow: Mapped[int | None] = mapped_column(Integer)
    ah_backlinks: Mapped[int | None] = mapped_column(BigInteger)
    ah_traffic: Mapped[int | None] = mapped_column(BigInteger)
    ah_keywords: Mapped[int | None] = mapped_column(Integer)
    ah_linked_domains: Mapped[int | None] = mapped_column(Integer)
    ah_data: Mapped[dict | None] = mapped_column(JSONB)          # усі отримані поля як є
    ah_fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    # --- Скор і плашки (M4) ---
    score: Mapped[int | None] = mapped_column(Integer, index=True)
    score_parts: Mapped[dict | None] = mapped_column(JSONB)      # складові скору й штрафи — для тултіпа «чому»
    badges: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    badge_why: Mapped[dict | None] = mapped_column(JSONB)        # плашка → пояснення
    scored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Ручне: статус користувача (Куплено / В роботі / Відкласти / Відхилено), нотатка, теги, рекомендації
    tags: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    recommendations: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = now_col()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 onupdate=func.now(), nullable=False)


class Link(Base):
    """Зв'язок «джерело → домен» з метриками з останньої вигрузки."""
    __tablename__ = "links"
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), primary_key=True)
    dr: Mapped[float | None] = mapped_column(Numeric(5, 1))
    dofollow_ref_domains: Mapped[int | None] = mapped_column(BigInteger)
    traffic: Mapped[int | None] = mapped_column(BigInteger)
    linked_pages: Mapped[int | None] = mapped_column(Integer)
    links_from_target: Mapped[int | None] = mapped_column(Integer)
    dofollow: Mapped[int | None] = mapped_column(Integer)
    ahrefs_first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    hosts: Mapped[list[str] | None] = mapped_column(ARRAY(Text))  # сирі хости, що звелися до домену
    first_upload_id: Mapped[int | None] = mapped_column(ForeignKey("uploads.id", ondelete="SET NULL"))
    last_upload_id: Mapped[int | None] = mapped_column(ForeignKey("uploads.id", ondelete="SET NULL"))
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # дата експорту
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_links_domain_id", "domain_id"),)


class DomainEvent(Base):
    """Історія переходів станів (ALIVE→NXDOMAIN, TAKEN→AVAILABLE ...)."""
    __tablename__ = "domain_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = now_col()
    kind: Mapped[str] = mapped_column(String(32))  # dns / availability / user / import ...
    from_state: Mapped[str | None] = mapped_column(String(32))
    to_state: Mapped[str | None] = mapped_column(String(32))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id", ondelete="SET NULL"))
    details: Mapped[dict | None] = mapped_column(JSONB)


class Run(Base):
    """Прогін воронки (або окремого етапу)."""
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    params: Mapped[dict | None] = mapped_column(JSONB)
    stats: Mapped[dict | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = now_col()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ApiUsage(Base):
    """Журнал витрат зовнішніх сервісів (Ahrefs units, запити RDAP ...)."""
    __tablename__ = "api_usage"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = now_col()
    service: Mapped[str] = mapped_column(String(32), index=True)
    requests: Mapped[int] = mapped_column(Integer, default=1)
    units: Mapped[float | None] = mapped_column(Numeric(14, 2))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id", ondelete="SET NULL"))
    details: Mapped[dict | None] = mapped_column(JSONB)


class AhrefsSnapshot(Base):
    """Сира відповідь Ahrefs по домену (історія; останнє — у domains.ah_*)."""
    __tablename__ = "ahrefs_snapshots"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = now_col()
    data: Mapped[dict | None] = mapped_column(JSONB)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id", ondelete="SET NULL"))


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 onupdate=func.now(), nullable=False)


class ZoneState(Base):
    """Стан доменної зони: чи wildcard (DNS неінформативний)."""
    __tablename__ = "zone_state"
    suffix: Mapped[str] = mapped_column(String(64), primary_key=True)
    wildcard: Mapped[bool] = mapped_column(Boolean, default=False)
    detail: Mapped[str | None] = mapped_column(Text)
    checked_at: Mapped[datetime] = now_col()


class SpamPattern(Base):
    """Словник спам-патернів у назві домену (редагується в UI)."""
    __tablename__ = "spam_patterns"
    id: Mapped[int] = mapped_column(primary_key=True)
    pattern: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(16), default="substring")  # substring / regex
    category: Mapped[str] = mapped_column(String(32), default="спам")
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true")
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = now_col()


class AvailCheck(Base):
    """Сира відповідь зовнішнього джерела на перевірку доступності (для розбору спірних випадків)."""
    __tablename__ = "avail_checks"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = now_col()
    service: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    http_code: Mapped[int | None] = mapped_column(Integer)
    raw: Mapped[str | None] = mapped_column(Text)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id", ondelete="SET NULL"))


class ServiceState(Base):
    """Стан зовнішнього сервісу: запобіжник (circuit breaker) і лічильники. Переживає рестарт."""
    __tablename__ = "service_state"
    service: Mapped[str] = mapped_column(String(64), primary_key=True)
    open_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # пауза до
    failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")  # помилок поспіль
    last_error: Mapped[str | None] = mapped_column(Text)
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_fail_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requests_total: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    throttled_total: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")  # 429 / 503
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 onupdate=func.now(), nullable=False)
