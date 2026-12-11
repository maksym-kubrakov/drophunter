"""Нагадування (M5): що потребує уваги користувача. Лише читання БД, без зовнішніх запитів."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session

from drophunter.settings_store import all_settings
from drophunter.team import Me, params as team_params, src_vis, vis

ORDER = {"urgent": 0, "warn": 1, "info": 2}


def build(db: Session, me: Me | None = None) -> list[dict]:
    """me=None — без фільтра (як «Уся команда»)."""
    s = all_settings(db)
    tp = team_params(me)
    V, S = vis(me), src_vis(me)
    q = lambda sql, **kw: db.execute(text(sql), {**tp, **kw})  # noqa: E731
    out: list[dict] = []

    def add(level, ico, txt, href, go):
        out.append({"level": level, "ico": ico, "text": txt, "href": href, "go": go})

    r = q("SELECT id, stats->'stages'->'ahrefs'->'plan' FROM runs WHERE status='confirm' ORDER BY id DESC LIMIT 1").first()
    if r:
        units = (r[1] or {}).get("forecast")
        add("urgent", "💳", f"Прогін №{r[0]} чекає вашого рішення щодо Ahrefs"
            + (f" (≈ {units:,} units)".replace(",", " ") if units else ""), f"/runs/{r[0]}", "Вирішити")
    r = q("""SELECT id, error FROM runs WHERE (params->>'scheduled')::boolean AND status='failed'
             AND started_at > now() - interval '2 days' ORDER BY id DESC LIMIT 1""").first()
    if r:
        add("urgent", "⚠", f"Автоматичний прогін №{r[0]} завершився з помилкою: {(r[1] or '')[:120]}",
            f"/runs/{r[0]}", "Подивитись")

    n = q(f"""SELECT count(*) FROM domains d LEFT JOIN user_domains ud ON ud.domain_id = d.id AND ud.user_id = :uid
             WHERE d.avail_status='SOON_FREE' AND ud.status IS DISTINCT FROM 'rejected' AND {V}
             AND ('pending delete' = ANY(d.avail_registry_status)
                  OR (coalesce(cardinality(d.avail_registry_status), 0) = 0
                      AND d.avail_expires_at <= now() + make_interval(days => :d)))""",
          d=int(s["remind.watchlist_days"])).scalar()
    if n:
        add("warn", "⏳", f"{n} доменів з watchlist звільняються найближчими днями (pending delete або кінець терміну "
            f"≤ {s['remind.watchlist_days']} дн.) — будьте готові зареєструвати", "/watchlist", "Watchlist")

    n = q("""SELECT count(*) FROM user_domains WHERE user_id = :uid AND status='later'
             AND status_at < now() - make_interval(days => :d)""", d=int(s["remind.later_days"])).scalar()
    if n:
        add("warn", "🕑", f"{n} відкладених доменів чекають понад {s['remind.later_days']} дн. — перегляньте ще раз",
            "/results?tab=mine&status=later", "Відкладені")
    n = q("""SELECT count(*) FROM user_domains WHERE user_id = :uid AND status='working'
             AND status_at < now() - make_interval(days => :d)""", d=int(s["remind.working_days"])).scalar()
    if n:
        add("info", "🛠", f"{n} доменів «В роботі» довше {s['remind.working_days']} дн. — купили чи відхиляємо?",
            "/results?tab=mine&status=working", "В роботі")

    n = q(f"""SELECT count(*) FROM sources s WHERE s.active AND {S} AND (s.last_export_at IS NULL
             OR s.last_export_at < now() - make_interval(days => :d))""", d=int(s["sources.stale_days"])).scalar()
    if n:
        add("warn", "📤", f"{n} джерел мають вигрузку, старшу за {s['sources.stale_days']} дн. — "
            "свіжі CSV з Ahrefs дадуть нові домени", "/sources", "Джерела")

    n = q(f"""SELECT count(*) FROM domains d WHERE d.prefilter_state = 'PASS' AND {V}
              AND d.avail_status IN ('AVAILABLE','PREMIUM','SOON_FREE','UNKNOWN')
              AND d.avail_checked_at < now() - make_interval(days => :d)""", d=int(s["remind.recheck_days"])).scalar()
    if n:
        add("info", "🔁", f"{n} кандидатів не перевірялись понад {s['remind.recheck_days']} дн. — "
            "запустіть повторну перевірку (Прогін → «Усі мої сайти заново»)", "/runs", "Прогін")

    used = float(q("""SELECT coalesce(sum(units), 0) FROM api_usage WHERE service='ahrefs'
                      AND at >= date_trunc('month', now())""").scalar())
    budget = float(s["ahrefs.budget_month"] or 0)
    if budget and used >= budget * float(s["remind.ahrefs_budget_pct"]) / 100:
        add("warn", "💳", f"Ahrefs: витрачено {used:,.0f} з {budget:,.0f} units місячного бюджету".replace(",", " "),
            "/settings#ahrefs", "Бюджет")

    rows = q("SELECT service, open_until FROM service_state WHERE open_until > now() ORDER BY open_until DESC").all()
    if rows:
        add("info", "⏸", "На паузі через ліміт: " + ", ".join(f"{r[0]} до {r[1]:%H:%M} UTC" for r in rows[:4])
            + " — відкладені домени перевіримо пізніше", "/runs#services", "Сервіси")

    return sorted(out, key=lambda x: ORDER[x["level"]])
