from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from drophunter.db import get_db
from drophunter.settings_store import get_setting
from drophunter.team import Me, params as team_params, src_vis, vis
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(dependencies=[Depends(require_login)])


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    stale_days = int(get_setting(db, "sources.stale_days"))
    tp = team_params(me)
    V, S = vis(me), src_vis(me)
    U = "TRUE" if me.team else "u.user_id = :uid"
    q = lambda sql, **kw: db.execute(text(sql), {**tp, **kw})  # noqa: E731
    norm = dict(q(f"SELECT d.norm_status, count(*) FROM domains d WHERE {V} GROUP BY 1").all())
    data = {
        "sources": q(f"SELECT count(*) FROM sources s WHERE {S}").scalar(),
        "sources_stale": q(
            f"SELECT count(*) FROM sources s WHERE s.active AND {S} AND (s.last_export_at IS NULL "
            "OR s.last_export_at < now() - make_interval(days => :d))", d=stale_days).scalar(),
        "stale_days": stale_days,
        "uploads_imported": q(f"SELECT count(*) FROM uploads u WHERE u.status='imported' AND {U}").scalar(),
        "uploads_pending": q(f"SELECT count(*) FROM uploads u WHERE u.status IN ('analyzing','ready','importing') AND {U}").scalar(),
        "domains_total": sum(norm.values()),
        "domains_ok": norm.get("OK", 0),
        "domains_invalid": norm.get("INVALID", 0),
        "domains_excluded": norm.get("EXCLUDED", 0),
        "domains_skipped": norm.get("SKIPPED", 0),
        "domains_dr10": q(f"SELECT count(*) FROM domains d WHERE d.norm_status='OK' AND d.max_dr >= 10 AND {V}").scalar(),
        "last_uploads": q(
            "SELECT u.id, u.filename, u.source_domain, u.status, u.imported_at, "
            "(u.stats->>'imported_new_domains')::int AS new_domains "
            f"FROM uploads u WHERE {U} ORDER BY u.id DESC LIMIT 8").all(),
        "last_run": q("SELECT id, status, finished_at, stats FROM runs WHERE status='done' "
                      "AND NOT coalesce((params->>'only_prefilter')::bool, false) ORDER BY id DESC LIMIT 1").first(),
        "active_run": q("SELECT id, status FROM runs WHERE status IN ('queued','running','stopping') ORDER BY id DESC LIMIT 1").first(),
        "pf_pass": q(f"SELECT count(*) FROM domains d WHERE d.prefilter_state='PASS' AND {V}").scalar(),
        "uploads_ready": q(f"SELECT count(*) FROM uploads u WHERE u.status='ready' AND {U}").scalar(),
        "uploads_busy": q(f"SELECT count(*) FROM uploads u WHERE u.status IN ('analyzing','importing') AND {U}").scalar(),
        "dns_never": q(f"SELECT count(*) FROM domains d WHERE d.norm_status='OK' AND d.dns_state IS NULL AND {V}").scalar(),
        "avail_free": q(f"SELECT count(*) FROM domains d WHERE d.avail_status IN ('AVAILABLE','PREMIUM') AND {V}").scalar(),
        "avail_soon": q(f"SELECT count(*) FROM domains d WHERE d.avail_status='SOON_FREE' AND {V}").scalar(),
        "recommended": q(f"""SELECT count(*) FROM domains d LEFT JOIN user_domains ud ON ud.domain_id = d.id AND ud.user_id = :uid
                             WHERE 'recommended' = ANY(d.badges) AND ud.status IS DISTINCT FROM 'rejected' AND {V}""").scalar(),
        "free_no_ahrefs": q(f"SELECT count(*) FROM domains d WHERE d.avail_status IN ('AVAILABLE','PREMIUM') "
                            f"AND d.prefilter_state='PASS' AND d.ah_fetched_at IS NULL AND {V}").scalar(),
        "avail_never": q(f"SELECT count(*) FROM domains d WHERE d.prefilter_state='PASS' AND d.avail_checked_at IS NULL AND {V}").scalar(),
        "jobs": dict(q("SELECT status::text, count(*) FROM procrastinate_jobs "
                       "WHERE status IN ('todo','doing','failed') GROUP BY 1").all()),
    }
    from drophunter import reminders, schedule
    from drophunter.settings_store import all_settings
    st = all_settings(db)
    nxt = next_step(data)
    rem = [r for r in reminders.build(db, me) if r["href"] != nxt.get("href")]
    last = q("""SELECT id, stats->'diff' FROM runs WHERE status='done' AND stats ? 'diff'
                ORDER BY id DESC LIMIT 1""").first()
    done_today = q("""SELECT 1 FROM runs WHERE params->>'scheduled_for' = to_char(now() AT TIME ZONE :tz, 'YYYY-MM-DD')""",
                   tz=str(st["schedule.tz"])).first() is not None
    return templates.TemplateResponse(request, "dashboard.html", {
        "d": data, "next": nxt, "nav": "dash", "reminders": rem,
        "last_diff": {"id": last[0], **(last[1] or {})} if last else None,
        "next_run": schedule.next_run(st, done_today=done_today), "sched": st})


@router.get("/reminders/count", response_class=HTMLResponse)
def reminders_count(me: Me = Depends(require_login), db: Session = Depends(get_db)):
    """Лічильник у бічній панелі: скільки нагадувань вимагають уваги (термінові + попередження)."""
    from drophunter import reminders
    n = sum(1 for r in reminders.build(db, me) if r["level"] != "info")
    return HTMLResponse(f'<span class="nav-count" title="Нагадувань: {n}">{n}</span>' if n else "<span></span>")


def next_step(d: dict) -> dict:
    """Одна підказка «що робити далі» — за станом системи, у порядку робочого процесу."""
    n = lambda v: f"{v:,}".replace(",", " ")  # noqa: E731
    if d["active_run"] and d["active_run"].status == "confirm":
        return {"title": "Прогін чекає вашого рішення щодо Ahrefs",
                "text": "Безкоштовні етапи завершено. Подивіться прогноз витрат units і підтвердіть або пропустіть.",
                "href": f"/runs/{d['active_run'].id}", "label": "Вирішити"}
    if d["active_run"]:
        return {"title": f"Іде прогін №{d['active_run'].id}",
                "text": "Можна закрити сторінку — прогін працює у фоні. Прогрес видно в лівій панелі.",
                "href": f"/runs/{d['active_run'].id}", "label": "Дивитись прогрес"}
    if d["uploads_busy"]:
        return {"title": "Файли обробляються",
                "text": f"Аналіз або імпорт ще триває ({d['uploads_busy']}). Зазвичай це кілька секунд.",
                "href": "/uploads", "label": "До завантажень"}
    if d["uploads_ready"]:
        return {"title": f"{d['uploads_ready']} файл(ів) готові до імпорту",
                "text": "Перегляньте прев'ю (джерело, гео) та імпортуйте — домени потраплять у всесвіт.",
                "href": "/uploads", "label": "Імпортувати"}
    if not d["domains_total"]:
        return {"title": "Завантажте перші вигрузки Ahrefs",
                "text": "Site Explorer → Outgoing links → Linked domains → Export. Можна багато CSV за раз.",
                "href": "/uploads", "label": "Завантажити CSV"}
    if d["dns_never"] or not d["last_run"]:
        return {"title": f"{n(d['dns_never'])} доменів ще не перевірені",
                "text": "Прогін перевірить DNS, знайде кандидатів на «вільний» і відсіє сміття. Безкоштовно.",
                "post": "/runs", "label": "Запустити прогін"}
    if d["avail_never"]:
        return {"title": f"{n(d['avail_never'])} доменів чекають перевірки доступності",
                "text": "Прогін спитає реєстр кожної зони, чи можна їх зареєструвати.",
                "post": "/runs", "label": "Запустити прогін"}
    if d["recommended"]:
        return {"title": f"{n(d['recommended'])} доменів рекомендовано",
                "text": "Вільні, з хорошими донорами й без ознак спаму. Перегляньте, позначте «Куплено» / «Відхилено».",
                "href": "/results?badge=recommended", "label": "Рекомендовані"}
    if d["avail_free"]:
        return {"title": f"{n(d['avail_free'])} доменів вільні для реєстрації",
                "text": "Реєстр підтвердив, що вони не зареєстровані. Перегляньте список і оцініть кращі "
                        "(Ahrefs-метрики й скор — етап M4).",
                "href": "/domains?avail=free", "label": "Вільні домени"}
    if d["avail_soon"]:
        return {"title": f"{n(d['avail_soon'])} доменів скоро звільняться",
                "text": "Вільних зараз немає, але ці не продовжені — стежимо в watchlist.",
                "href": "/watchlist", "label": "Watchlist"}
    return {"title": f"{n(d['pf_pass'])} доменів пройшли префільтр",
            "text": "Вільних серед них поки немає. Додайте свіжі вигрузки — що більше джерел, то більше знахідок.",
            "href": "/uploads", "label": "Завантажити CSV"}
