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
        "jobs": dict(q("SELECT status::text, count(*) FROM procrastinate_jobs "
                       "WHERE status IN ('todo','doing','failed') GROUP BY 1").all()),
    }
    return templates.TemplateResponse(request, "dashboard.html",
                                      {"d": data, "next": next_step(data), "nav": "dash"})


def next_step(d: dict) -> dict:
    """Одна підказка «що робити далі» — за станом системи, у порядку робочого процесу."""
    n = lambda v: f"{v:,}".replace(",", " ")  # noqa: E731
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
    return {"title": f"{n(d['pf_pass'])} доменів пройшли префільтр",
            "text": "Це кандидати для перевірки доступності (етап M3). Перегляньте список і приберіть сміття "
                    "через спам-словник.",
            "href": "/domains?pf=PASS", "label": "Переглянути"}
