"""Скор 0–100 і плашки (M4). Прозора формула: кожна складова й штраф пояснені людською мовою.

Ваги й пороги — у Налаштуваннях (settings_store.DEFAULTS, ключі score.*).
"""
from __future__ import annotations

import math
from datetime import datetime, timezone

import psycopg
from psycopg.types.json import Jsonb

BADGES = {
    "recommended": "🟢 Рекомендовано",
    "risky": "🔴 Ризиковано",
    "new_drop": "🆕 Нещодавно звільнився",
    "soon_free": "⏳ Скоро звільниться",
    "intercepted": "↩️ Перехоплено",
    "premium": "💎 Преміум-ціна",
    "template": "📎 Шаблонне посилання",
    "little_data": "🗂 Мало даних",
}


def _lin(v: float, full: float) -> float:
    return max(0.0, min(1.0, v / full)) if full else 0.0


def _log(v: float, full: float) -> float:
    return max(0.0, min(1.0, math.log10(v + 1) / math.log10(full + 1))) if full > 0 else 0.0


def compute(d: dict, s: dict) -> tuple[int, dict, list[str], dict]:
    """d: поля домену + networks, new_drop, intercepted. Повертає (скор, складові, плашки, пояснення плашок)."""
    has_ah = d.get("ah_fetched_at") is not None
    dr = float(d["ah_dr"]) if has_ah and d.get("ah_dr") is not None else float(d.get("max_dr") or 0)
    ah = (lambda k: int(d.get(k) or 0)) if has_ah else (lambda k: 0)   # без Ahrefs — лише CSV
    rd_df, rd = ah("ah_refdomains_dofollow"), ah("ah_refdomains")
    traffic, linked = ah("ah_traffic"), ah("ah_linked_domains")
    nets = int(d.get("networks") or 0)
    ratio = rd_df / rd if rd else None

    parts = []

    def part(key, label, shown, frac, weight):
        pts = round(frac * float(weight), 1)
        parts.append({"key": key, "label": label, "value": shown, "points": pts, "max": float(weight)})

    part("dr", "DR" + ("" if has_ah else " (з CSV)"), f"{dr:g}", _lin(dr, float(s["score.dr_full"])), s["score.w_dr"])
    part("rd", "Dofollow-донори", f"{rd_df:,}".replace(",", " ") if has_ah else "немає даних",
         _log(rd_df, float(s["score.rd_full"])), s["score.w_rd"])
    part("dofollow", "Частка dofollow", f"{ratio:.0%}" if ratio is not None else "—",
         ratio if ratio is not None else 0.0, s["score.w_dofollow"])
    part("sources", "Наших джерел (мереж)", str(nets), _lin(nets, float(s["score.sources_full"])), s["score.w_sources"])
    part("traffic", "Органічний трафік", f"{traffic:,}".replace(",", " ") if has_ah else "немає даних",
         _log(traffic, float(s["score.traffic_full"])), s["score.w_traffic"])

    penalties = []
    if has_ah and linked >= int(s["score.linkfarm_linked"]):
        penalties.append({"key": "linkfarm", "points": -float(s["score.pen_linkfarm"]),
                          "label": f"Сам лінкує на {linked:,} доменів — схоже на лінкофарм / PBN".replace(",", " ")})
    if has_ah and dr >= float(s["score.dr_inflated_dr"]) and rd_df < int(s["score.dr_inflated_rd"]):
        penalties.append({"key": "dr_inflated", "points": -float(s["score.pen_dr_inflated"]),
                          "label": f"DR {dr:g} при лише {rd_df} dofollow-донорах — можлива накрутка DR"})
    if has_ah and rd >= 30 and ratio is not None and ratio < 0.25:
        penalties.append({"key": "low_dofollow", "points": -float(s["score.pen_low_dofollow"]),
                          "label": f"Лише {ratio:.0%} донорів dofollow — переважно nofollow/спамні згадки"})

    score = int(round(max(0.0, min(100.0, sum(p["points"] for p in parts) + sum(p["points"] for p in penalties)))))

    badges, why = [], {}
    st = d.get("avail_status")
    reasons = d.get("prefilter_reasons") or []
    little = (not has_ah) or (dr < 1 and rd_df == 0)
    if penalties:
        badges.append("risky")
        why["risky"] = "; ".join(p["label"] for p in penalties)
    if st == "AVAILABLE" and has_ah and not penalties and not little and score >= int(s["score.recommend_min"]):
        badges.append("recommended")
        why["recommended"] = f"Вільний, скор {score} ≥ {s['score.recommend_min']}, ризиків не знайдено"
    if d.get("new_drop"):
        badges.append("new_drop")
        why["new_drop"] = d["new_drop"]
    if st == "SOON_FREE":
        badges.append("soon_free")
        exp = d.get("avail_expires_at")
        why["soon_free"] = "Не продовжений" + (f", термін до {exp:%Y-%m-%d}" if exp else "") + " — у watchlist"
    if d.get("intercepted"):
        badges.append("intercepted")
        why["intercepted"] = d["intercepted"]
    if st == "PREMIUM":
        badges.append("premium")
        why["premium"] = "Вільний, але коротка назва в зоні з преміум-цінами — ціну уточнюйте в реєстратора"
    if any(str(r).startswith("template|") for r in reasons):
        badges.append("template")
        why["template"] = "Посилання з футера/шаблону мережі сайтів, а не редакційне"
    if little:
        badges.append("little_data")
        why["little_data"] = ("Ще не перевірявся в Ahrefs — скор рахується лише з CSV" if not has_ah
                              else "Ahrefs не має даних (DR 0, донорів 0)")
    return score, {"parts": parts, "penalties": penalties, "ahrefs": has_ah}, badges, why


def fresh_days(s: dict) -> int:
    """Скільки днів тримати плашку «Нещодавно звільнився»: до наступної автоперевірки (+2 дні запасу)."""
    return int(s.get("schedule.every_days") or 14) + 2


SCOPE = ("d.norm_status = 'OK' AND (d.avail_status IS NOT NULL OR EXISTS (SELECT 1 FROM user_domains ud WHERE ud.domain_id = d.id) "
         "OR d.ah_fetched_at IS NOT NULL)")


def rescore(conn: psycopg.Connection, s: dict, ids: list[int] | None = None, run_id: int | None = None) -> int:
    """Перерахувати скор і плашки (дешево: без зовнішніх запитів)."""
    where = SCOPE + (" AND d.id = ANY(%(ids)s)" if ids is not None else "")
    rows = conn.execute(f"""
        SELECT d.id, d.max_dr, d.ah_dr, d.ah_refdomains, d.ah_refdomains_dofollow, d.ah_traffic,
               d.ah_linked_domains, d.ah_fetched_at, d.avail_status, d.avail_expires_at, d.prefilter_reasons, d.badges,
               (SELECT count(DISTINCT coalesce('g' || s.group_id, 's' || s.id))
                  FROM links l JOIN sources s ON s.id = l.source_id WHERE l.domain_id = d.id) AS networks,
               (SELECT 'DNS: ' || e.from_state || ' → ' || e.to_state || ' ' || to_char(e.at, 'YYYY-MM-DD')
                  FROM domain_events e WHERE e.domain_id = d.id AND e.kind = 'dns' AND e.from_state = 'ALIVE'
                   AND e.to_state IN ('NXDOMAIN','NO_NS') AND e.at > now() - interval '30 days'
                  ORDER BY e.at DESC LIMIT 1) AS dns_died,
               (SELECT to_char(e.at, 'YYYY-MM-DD') FROM domain_events e WHERE e.domain_id = d.id
                   AND e.kind = 'availability' AND e.to_state IN ('AVAILABLE','PREMIUM')
                   AND e.from_state IN ('TAKEN','SOON_FREE','RESERVED')
                   AND e.at > now() - make_interval(days => %(fresh)s) ORDER BY e.at DESC LIMIT 1) AS freed_at,
               (SELECT e.from_state || ' → ' || e.to_state || ' ' || to_char(e.at, 'YYYY-MM-DD')
                  FROM domain_events e WHERE e.domain_id = d.id AND e.kind = 'availability'
                   AND e.from_state IN ('AVAILABLE','PREMIUM','SOON_FREE') AND e.to_state = 'TAKEN'
                   AND e.at > now() - interval '60 days' ORDER BY e.at DESC LIMIT 1) AS taken_ev
        FROM domains d WHERE {where}""",
        {"ids": ids, "fresh": fresh_days(s)}).fetchall()
    cols = ["id", "max_dr", "ah_dr", "ah_refdomains", "ah_refdomains_dofollow", "ah_traffic", "ah_linked_domains",
            "ah_fetched_at", "avail_status", "avail_expires_at", "prefilter_reasons", "old_badges", "networks", "dns_died",
            "freed_at", "taken_ev"]
    now = datetime.now(timezone.utc)
    with conn.transaction():
        for r in rows:
            d = dict(zip(cols, r))
            if d["avail_status"] in ("AVAILABLE", "PREMIUM") and (d["dns_died"] or d["freed_at"]):
                d["new_drop"] = (f"Сайт нещодавно перестав працювати ({d['dns_died']}), реєстр підтвердив: вільний"
                                 if d["dns_died"] else f"Раніше був зайнятий, звільнився {d['freed_at']}")
            if d["avail_status"] == "TAKEN" and d["taken_ev"]:
                d["intercepted"] = f"Хтось зареєстрував раніше: {d['taken_ev']}"
            score, parts, badges, why = compute(d, s)
            conn.execute("""UPDATE domains SET score=%s, score_parts=%s, badges=%s, badge_why=%s, scored_at=%s
                            WHERE id=%s""", (score, Jsonb(parts), badges, Jsonb(why), now, d["id"]))
            old = set(d["old_badges"] or [])
            for b in ("recommended", "risky"):          # історія: коли домен став рекомендованим / ризикованим
                if b in badges and b not in old:
                    conn.execute("""INSERT INTO domain_events (domain_id, kind, from_state, to_state, run_id, details)
                                    VALUES (%s, 'score', NULL, %s, %s, %s)""",
                                 (d["id"], b, run_id, Jsonb({"score": score})))
    return len(rows)
