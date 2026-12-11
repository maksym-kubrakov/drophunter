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
        "jobs": dict(q("SELECT status::text, count(*) FROM procrastinate_jobs "
                       "WHERE status IN ('todo','doing','failed') GROUP BY 1").all()),
    }
    return templates.TemplateResponse(request, "dashboard.html", {"d": data, "nav": "dash"})
