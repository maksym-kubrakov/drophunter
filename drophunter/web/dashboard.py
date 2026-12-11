from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from drophunter.db import get_db
from drophunter.settings_store import get_setting
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(dependencies=[Depends(require_login)])


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    stale_days = int(get_setting(db, "sources.stale_days"))
    q = lambda sql, **kw: db.execute(text(sql), kw)  # noqa: E731
    norm = dict(q("SELECT norm_status, count(*) FROM domains GROUP BY 1").all())
    data = {
        "sources": q("SELECT count(*) FROM sources").scalar(),
        "sources_stale": q(
            "SELECT count(*) FROM sources WHERE active AND (last_export_at IS NULL "
            "OR last_export_at < now() - make_interval(days => :d))", d=stale_days).scalar(),
        "stale_days": stale_days,
        "uploads_imported": q("SELECT count(*) FROM uploads WHERE status='imported'").scalar(),
        "uploads_pending": q("SELECT count(*) FROM uploads WHERE status IN ('analyzing','ready','importing')").scalar(),
        "domains_total": sum(norm.values()),
        "domains_ok": norm.get("OK", 0),
        "domains_invalid": norm.get("INVALID", 0),
        "domains_excluded": norm.get("EXCLUDED", 0),
        "domains_dr10": q("SELECT count(*) FROM domains WHERE norm_status='OK' AND max_dr >= 10").scalar(),
        "last_uploads": q(
            "SELECT u.id, u.filename, u.source_domain, u.status, u.imported_at, "
            "(u.stats->>'imported_new_domains')::int AS new_domains "
            "FROM uploads u ORDER BY u.id DESC LIMIT 8").all(),
        "last_run": q("SELECT id, status, finished_at, stats FROM runs WHERE status='done' "
                      "AND NOT coalesce((params->>'only_prefilter')::bool, false) ORDER BY id DESC LIMIT 1").first(),
        "active_run": q("SELECT id, status FROM runs WHERE status IN ('queued','running','stopping') ORDER BY id DESC LIMIT 1").first(),
        "pf_pass": q("SELECT count(*) FROM domains WHERE prefilter_state='PASS'").scalar(),
        "uploads_ready": q("SELECT count(*) FROM uploads WHERE status='ready'").scalar(),
        "uploads_busy": q("SELECT count(*) FROM uploads WHERE status IN ('analyzing','importing')").scalar(),
        "dns_never": q("SELECT count(*) FROM domains WHERE norm_status='OK' AND dns_state IS NULL").scalar(),
        "avail_free": q("SELECT count(*) FROM domains WHERE avail_status IN ('AVAILABLE','PREMIUM')").scalar(),
        "avail_soon": q("SELECT count(*) FROM domains WHERE avail_status='SOON_FREE'").scalar(),
        "recommended": q("SELECT count(*) FROM domains WHERE 'recommended' = ANY(badges) "
                         "AND user_status IS DISTINCT FROM 'rejected'").scalar(),
        "free_no_ahrefs": q("SELECT count(*) FROM domains WHERE avail_status IN ('AVAILABLE','PREMIUM') "
                            "AND prefilter_state='PASS' AND ah_fetched_at IS NULL").scalar(),
        "avail_never": q("SELECT count(*) FROM domains WHERE prefilter_state='PASS' AND avail_checked_at IS NULL").scalar(),
        "jobs": dict(q("SELECT status::text, count(*) FROM procrastinate_jobs "
                       "WHERE status IN ('todo','doing','failed') GROUP BY 1").all()),
    }
    from drophunter import reminders, schedule
    from drophunter.settings_store import all_settings
    st = all_settings(db)
    nxt = next_step(data)
    rem = [r for r in reminders.build(db) if r["href"] != nxt.get("href")]
    last = q("""SELECT id, stats->'diff' FROM runs WHERE status='done' AND stats ? 'diff'
                ORDER BY id DESC LIMIT 1""").first()
    done_today = q("""SELECT 1 FROM runs WHERE params->>'scheduled_for' = to_char(now() AT TIME ZONE :tz, 'YYYY-MM-DD')""",
                   tz=str(st["schedule.tz"])).first() is not None
    return templates.TemplateResponse(request, "dashboard.html", {
        "d": data, "next": nxt, "nav": "dash", "reminders": rem,
        "last_diff": {"id": last[0], **(last[1] or {})} if last else None,
        "next_run": schedule.next_run(st, done_today=done_today), "sched": st})


@router.get("/reminders/count", response_class=HTMLResponse)
def reminders_count(db: Session = Depends(get_db)):
    """Лічильник у бічній панелі: скільки нагадувань вимагають уваги (термінові + попередження)."""
    from drophunter import reminders
    n = sum(1 for r in reminders.build(db) if r["level"] != "info")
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
