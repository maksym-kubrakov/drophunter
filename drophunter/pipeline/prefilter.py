"""Префільтр: дешеве відсіювання кандидатів ДО будь-яких лімітованих/платних запитів.

Результат для кожного кандидата (dns_candidate = true):
  PASS — іде на перевірку доступності (M3)
  FAIL — відсіяно (причини в prefilter_reasons)
  BIN  — «кошик»: зона не з whitelist для гео джерел (не видаляється, можна переглянути)
Причини зберігаються як "код|пояснення", код — для фільтрів у UI.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass

import psycopg

from drophunter.settings_store import geo_cc

log = logging.getLogger("drophunter.prefilter")

REASON_LABELS = {
    "zone": "Зона не з whitelist для гео",
    "low_dr": "Низький DR / мало джерел",
    "spam": "Спам-патерн у назві",
    "template": "Шаблонне посилання (футер мережі)",
    "no_sources": "Немає активних джерел",
}


@dataclass
class Pattern:
    id: int
    pattern: str
    kind: str
    category: str
    rx: re.Pattern | None = None

    def match(self, label: str) -> bool:
        if self.kind == "regex":
            return bool(self.rx and self.rx.search(label))
        return self.pattern.lower() in label


def load_patterns(conn: psycopg.Connection) -> list[Pattern]:
    out = []
    for pid, pattern, kind, category in conn.execute(
            "SELECT id, pattern, kind, category FROM spam_patterns WHERE active ORDER BY id"):
        p = Pattern(pid, pattern, kind, category)
        if kind == "regex":
            try:
                p.rx = re.compile(pattern, re.IGNORECASE)
            except re.error as e:
                log.warning("bad regex #%s %r: %s", pid, pattern, e)
                continue
        out.append(p)
    return out


def label_of(name: str, suffix: str | None) -> str:
    if suffix and name.endswith("." + suffix):
        return name[: -len(suffix) - 1]
    return name.split(".")[0]


def spam_hits(patterns: list[Pattern], name: str, unicode_name: str | None, suffix: str | None) -> list[Pattern]:
    labels = {label_of(name, suffix)}
    if unicode_name:
        labels.add(label_of(unicode_name, suffix))
    return [p for p in patterns if any(p.match(lbl) for lbl in labels)]


def zone_allowed(suffix: str | None, geos: list[str], s: dict) -> bool:
    if not suffix:
        return False
    tld = suffix.rsplit(".", 1)[-1]
    allowed = set(s["prefilter.zones_global"])
    by_geo = s.get("prefilter.zones_by_geo") or {}
    for g in geos:
        allowed.update(by_geo.get(g, []))
        if s["prefilter.zones_geo_cc"] and geo_cc(g) == tld:
            return True
    return suffix in allowed


def evaluate(row: dict, patterns: list[Pattern], s: dict) -> tuple[str, list[str]]:
    """row: name, unicode_name, suffix, max_dr, active_sources, geos, networks, groups, grouped_sources."""
    reasons: list[str] = []
    if not row["active_sources"]:
        return "FAIL", ["no_sources|усі джерела вимкнені"]
    if not zone_allowed(row["suffix"], row["geos"] or [], s):
        geos = ", ".join(row["geos"] or []) or "без гео"
        return "BIN", [f"zone|.{row['suffix']} не дозволена для гео {geos}"]

    dr = float(row["max_dr"] or 0)
    n = row["active_sources"]
    if (n >= s["prefilter.template_min_sources"] and row["groups"] == 1 and row["grouped_sources"] == n
            and dr <= s["prefilter.template_max_dr"]):
        reasons.append(f"template|{n} джерел однієї мережі, DR {dr:g}")

    if not (dr >= s["prefilter.min_dr"]
            or (n >= s["prefilter.min_sources"] and row["networks"] >= s["prefilter.min_networks"])):
        reasons.append(f"low_dr|DR {dr:g} < {s['prefilter.min_dr']}, джерел {n}, мереж {row['networks']}")

    for p in spam_hits(patterns, row["name"], row["unicode_name"], row["suffix"]):
        reasons.append(f"spam|{p.category}: {p.pattern[:40]}")

    return ("FAIL" if reasons else "PASS"), reasons


CANDIDATES_SQL = """
SELECT d.id, d.name, d.unicode_name, d.suffix, d.max_dr,
       count(s.id) AS active_sources,
       coalesce((SELECT array_agg(DISTINCT g) FROM unnest(array_agg(s.geo)) sg, unnest(string_to_array(sg, ',')) g),
                '{}') AS geos,
       count(DISTINCT coalesce('g' || s.group_id, 's' || s.id)) FILTER (WHERE s.id IS NOT NULL) AS networks,
       count(DISTINCT s.group_id) AS groups,
       count(s.id) FILTER (WHERE s.group_id IS NOT NULL) AS grouped_sources
FROM domains d
LEFT JOIN links l ON l.domain_id = d.id
LEFT JOIN sources s ON s.id = l.source_id AND s.active
WHERE d.norm_status = 'OK' AND d.dns_candidate
GROUP BY d.id
"""


def run_prefilter(conn: psycopg.Connection, settings: dict) -> dict:
    patterns = load_patterns(conn)
    counts: dict[str, int] = {"PASS": 0, "FAIL": 0, "BIN": 0}
    reason_counts: dict[str, int] = {}
    with conn.transaction():
        conn.execute("CREATE TEMP TABLE tmp_pf (id bigint, state text, reasons text[]) ON COMMIT DROP")
        cur = conn.execute(CANDIDATES_SQL)
        cols = [c.name for c in cur.description]
        results = []
        for rec in cur.fetchall():
            row = dict(zip(cols, rec))
            state, reasons = evaluate(row, patterns, settings)
            counts[state] += 1
            for r in reasons:
                code = r.split("|", 1)[0]
                reason_counts[code] = reason_counts.get(code, 0) + 1
            results.append((row["id"], state, reasons))
        with conn.cursor().copy("COPY tmp_pf FROM STDIN") as copy:
            for r in results:
                copy.write_row(r)
        conn.execute("""
            UPDATE domains d SET prefilter_state = t.state, prefilter_reasons = t.reasons, prefilter_at = now()
            FROM tmp_pf t WHERE d.id = t.id""")
        # хто перестав бути кандидатом — знімаємо результат префільтра
        conn.execute("""
            UPDATE domains SET prefilter_state = NULL, prefilter_reasons = NULL, prefilter_at = now()
            WHERE prefilter_state IS NOT NULL AND (dns_candidate IS NOT TRUE OR norm_status <> 'OK')""")
    log.info("prefilter: %s %s", counts, reason_counts)
    return {"states": counts, "reasons": reason_counts}
