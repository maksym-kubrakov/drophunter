"""Аналіз (прев'ю) та імпорт вигрузки у «всесвіт» доменів.

Імпорт ідемпотентний: повторний імпорт того самого файлу нічого не дублює,
а новіша вигрузка того самого джерела оновлює метрики зв'язків.
"""
from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

import psycopg
from psycopg.types.json import Jsonb

from drophunter.db import pg_connect
from drophunter.importer.csvparse import read_file
from drophunter.importer.normalize import OK, Norm, normalize

log = logging.getLogger("drophunter.import")

MAX_HOSTS_PER_LINK = 20


@dataclass
class Agg:
    """Агрегат по одному registrable-домену в межах одного файлу."""
    norm: Norm
    dr: float | None = None
    dofollow_ref_domains: int | None = None
    traffic: int | None = None
    linked_pages: int = 0
    links_from_target: int = 0
    dofollow: int = 0
    first_seen: datetime | None = None
    hosts: set[str] = field(default_factory=set)


def _max(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def aggregate(path: str) -> tuple[dict[str, Agg], dict]:
    parsed = read_file(path)
    aggs: dict[str, Agg] = {}
    cache: dict[str, Norm] = {}
    for row in parsed.rows:
        raw = row.domain.strip()
        norm = cache.get(raw)
        if norm is None:
            norm = cache[raw] = normalize(raw)
        a = aggs.get(norm.name)
        if a is None:
            a = aggs[norm.name] = Agg(norm=norm)
        a.dr = _max(a.dr, row.dr)
        a.dofollow_ref_domains = _max(a.dofollow_ref_domains, row.dofollow_ref_domains)
        a.traffic = _max(a.traffic, row.traffic)
        a.linked_pages += row.linked_pages or 0
        a.links_from_target += row.links_from_target or 0
        a.dofollow += row.dofollow or 0
        if row.first_seen and (a.first_seen is None or row.first_seen < a.first_seen):
            a.first_seen = row.first_seen
        if len(a.hosts) < MAX_HOSTS_PER_LINK:
            a.hosts.add(raw.lower()[:300])

    status_counts = Counter(a.norm.status for a in aggs.values())
    reasons = Counter(a.norm.reason for a in aggs.values() if a.norm.status != OK)
    zones = Counter(a.norm.suffix for a in aggs.values() if a.norm.status == OK)
    dr_buckets = Counter()
    for a in aggs.values():
        if a.norm.status == OK:
            d = a.dr or 0
            dr_buckets["0" if d < 1 else "1-9" if d < 10 else "10-29" if d < 30 else "30-49" if d < 50 else "50+"] += 1
    stats = {
        "encoding": parsed.encoding,
        "delimiter": {"\t": "TAB", ",": "кома", ";": "крапка з комою"}.get(parsed.delimiter, parsed.delimiter),
        "columns_found": sorted(parsed.columns),
        "rows_total": len(parsed.rows),
        "bad_lines": len(parsed.bad_lines),
        "bad_lines_sample": parsed.bad_lines[:20],
        "domains_unique": len(aggs),
        "domains_ok": status_counts.get("OK", 0),
        "domains_invalid": status_counts.get("INVALID", 0),
        "domains_excluded": status_counts.get("EXCLUDED", 0),
        "reasons_top": reasons.most_common(15),
        "zones_top": zones.most_common(15),
        "dr_buckets": dr_buckets,
        "invalid_sample": [
            [n, a.norm.reason] for n, a in aggs.items() if a.norm.status != OK
        ][:40],
    }
    return aggs, stats


def count_new(conn: psycopg.Connection, names: list[str]) -> int:
    row = conn.execute(
        "SELECT count(*) FROM unnest(%s::text[]) AS n(name) "
        "WHERE NOT EXISTS (SELECT 1 FROM domains d WHERE d.name = n.name)",
        (names,),
    ).fetchone()
    return row[0]


def analyze_upload(upload_id: int) -> None:
    with pg_connect() as conn:
        path = conn.execute("SELECT stored_path FROM uploads WHERE id=%s", (upload_id,)).fetchone()[0]
        try:
            aggs, stats = aggregate(path)
            stats["domains_new"] = count_new(conn, list(aggs))
            stats["domains_new_ok"] = count_new(conn, [n for n, a in aggs.items() if a.norm.status == OK])
            conn.execute(
                "UPDATE uploads SET status='ready', stats=%s, error=NULL WHERE id=%s",
                (Jsonb(stats), upload_id),
            )
        except Exception as e:  # noqa: BLE001 — показуємо користувачу будь-яку причину
            log.exception("analyze failed upload=%s", upload_id)
            conn.execute("UPDATE uploads SET status='failed', error=%s WHERE id=%s", (str(e), upload_id))
    log.info("analyzed upload=%s", upload_id)


def mark_failed(upload_id: int, error: str) -> None:
    with pg_connect() as conn:
        conn.execute("UPDATE uploads SET status='failed', error=%s WHERE id=%s", (error[:2000], upload_id))


def import_upload(upload_id: int) -> dict:
    """Імпорт у всесвіт. Повертає лічильники."""
    with pg_connect() as conn:
        up = conn.execute(
            "SELECT stored_path, source_domain, geo, export_at, created_at, user_id FROM uploads WHERE id=%s",
            (upload_id,),
        ).fetchone()
        if up is None:
            raise ValueError(f"upload {upload_id} не знайдено")
        path, source_domain, geo, export_at, created_at, user_id = up
        if not source_domain:
            conn.execute("UPDATE uploads SET status='failed', error=%s WHERE id=%s",
                         ("не вказано сайт-джерело", upload_id))
            return {}
        seen_at = export_at or created_at
        try:
            aggs, stats = aggregate(path)
        except Exception as e:  # noqa: BLE001
            conn.execute("UPDATE uploads SET status='failed', error=%s WHERE id=%s", (str(e), upload_id))
            raise
        from drophunter import geo as geo_rules
        with conn.transaction():
            old = conn.execute("SELECT geo FROM sources WHERE domain=%s", (source_domain,)).fetchone()
            source_geo = geo_rules.for_source(source_domain, geo, old[0] if old else None)
            source_id = conn.execute(
                """INSERT INTO sources (domain, geo) VALUES (%s, %s)
                   ON CONFLICT (domain) DO UPDATE SET geo = EXCLUDED.geo
                   RETURNING id""",
                (source_domain, source_geo),
            ).fetchone()[0]
            if user_id:   # сайт-джерело стає «своїм» для того, хто завантажив вигрузку
                conn.execute("""INSERT INTO user_sources (user_id, source_id) VALUES (%s, %s)
                                ON CONFLICT DO NOTHING""", (user_id, source_id))
            conn.execute("""
                CREATE TEMP TABLE tmp_import (
                    name text, unicode_name text, suffix text, tld text, norm_status text, norm_reason text,
                    dr numeric, dofollow_ref_domains bigint, traffic bigint, linked_pages int,
                    links_from_target int, dofollow int, first_seen timestamp, hosts text[]
                ) ON COMMIT DROP""")
            with conn.cursor().copy(
                "COPY tmp_import FROM STDIN"
            ) as copy:
                for name, a in aggs.items():
                    n = a.norm
                    copy.write_row((
                        name, n.unicode_name, n.suffix, n.tld, n.status, n.reason,
                        a.dr, a.dofollow_ref_domains, a.traffic, a.linked_pages,
                        a.links_from_target, a.dofollow, a.first_seen, sorted(a.hosts),
                    ))
            new_domains = conn.execute("""
                INSERT INTO domains (name, unicode_name, suffix, tld, norm_status, norm_reason, first_upload_id)
                SELECT name, unicode_name, suffix, tld, norm_status, norm_reason, %s FROM tmp_import
                ON CONFLICT (name) DO NOTHING""", (upload_id,)).rowcount
            links_upserted = conn.execute("""
                INSERT INTO links (source_id, domain_id, dr, dofollow_ref_domains, traffic, linked_pages,
                                   links_from_target, dofollow, ahrefs_first_seen, hosts,
                                   first_upload_id, last_upload_id, first_seen_at, last_seen_at)
                SELECT %(src)s, d.id, t.dr, t.dofollow_ref_domains, t.traffic, t.linked_pages,
                       t.links_from_target, t.dofollow, t.first_seen, t.hosts,
                       %(up)s, %(up)s, %(seen)s, %(seen)s
                FROM tmp_import t JOIN domains d ON d.name = t.name
                ON CONFLICT (source_id, domain_id) DO UPDATE SET
                    dr = EXCLUDED.dr, dofollow_ref_domains = EXCLUDED.dofollow_ref_domains,
                    traffic = EXCLUDED.traffic, linked_pages = EXCLUDED.linked_pages,
                    links_from_target = EXCLUDED.links_from_target, dofollow = EXCLUDED.dofollow,
                    ahrefs_first_seen = EXCLUDED.ahrefs_first_seen, hosts = EXCLUDED.hosts,
                    last_upload_id = EXCLUDED.last_upload_id, last_seen_at = EXCLUDED.last_seen_at,
                    first_seen_at = LEAST(links.first_seen_at, EXCLUDED.first_seen_at)
                WHERE links.last_seen_at IS NULL OR EXCLUDED.last_seen_at >= links.last_seen_at
                """, {"src": source_id, "up": upload_id, "seen": seen_at}).rowcount
            # денормалізовані агрегати для швидкої фільтрації (макс. DR, к-сть джерел)
            conn.execute("""
                UPDATE domains d SET max_dr = s.max_dr, sources_count = s.cnt, updated_at = now()
                FROM (
                    SELECT l.domain_id, max(l.dr) AS max_dr, count(*) AS cnt
                    FROM links l
                    WHERE l.domain_id IN (SELECT d2.id FROM domains d2 JOIN tmp_import t ON t.name = d2.name)
                    GROUP BY l.domain_id
                ) s
                WHERE d.id = s.domain_id
                  AND (d.max_dr IS DISTINCT FROM s.max_dr OR d.sources_count <> s.cnt)""")
            conn.execute("""
                UPDATE sources SET last_export_at = GREATEST(last_export_at, %s) WHERE id = %s""",
                (seen_at, source_id))
            stats["imported_new_domains"] = new_domains
            stats["imported_links"] = links_upserted
            conn.execute(
                "UPDATE uploads SET status='imported', source_id=%s, imported_at=%s, stats=%s, error=NULL "
                "WHERE id=%s",
                (source_id, datetime.now(timezone.utc), Jsonb(stats), upload_id),
            )
        from drophunter import skiplist
        from drophunter.pipeline.run import _settings
        try:
            stats["skipped_total"] = skiplist.apply(conn, _settings())["total"]
        except Exception:  # noqa: BLE001 — пропуск великих сайтів не має ламати імпорт
            log.exception("skiplist.apply after import failed")
    log.info("imported upload=%s new_domains=%s links=%s", upload_id, new_domains, links_upserted)
    return {"new_domains": new_domains, "links": links_upserted}


def renormalize_all() -> dict:
    """Переграти нормалізацію (після зміни config/normalize.yaml): оновлює статус/причину/зону.
    Назва домену не змінюється."""
    from drophunter.importer import normalize as nm
    nm.rules.cache_clear()
    changed = 0
    with pg_connect() as conn:
        rows = conn.execute("SELECT id, name, norm_status, norm_reason, suffix FROM domains").fetchall()
        updates = []
        for i, name, st, reason, suffix in rows:
            n = nm.normalize(name)
            # для INVALID-рядків, що й далі INVALID, назву не чіпаємо; змінився лише статус/причина
            if (n.status, n.reason, n.suffix) != (st, reason, suffix):
                updates.append((i, n.status, n.reason, n.suffix, n.tld))
        with conn.transaction():
            conn.execute("CREATE TEMP TABLE tmp_rn (id bigint, st text, reason text, suffix text, tld text) ON COMMIT DROP")
            with conn.cursor().copy("COPY tmp_rn FROM STDIN") as copy:
                for u in updates:
                    copy.write_row(u)
            changed = conn.execute("""UPDATE domains d SET norm_status=t.st, norm_reason=t.reason,
                                      suffix=t.suffix, tld=t.tld, updated_at=now()
                                      FROM tmp_rn t WHERE d.id=t.id""").rowcount
    log.info("renormalize: %s changed", changed)
    return {"changed": changed}
