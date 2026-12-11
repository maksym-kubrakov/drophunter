from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from drophunter import tasks
from drophunter.db import get_db
from drophunter.models import Run
from drophunter.pipeline.prefilter import REASON_LABELS
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(prefix="/runs", dependencies=[Depends(require_login)])

ACTIVE = ("queued", "running", "stopping", "confirm")


def active_run(db: Session) -> Run | None:
    return db.scalar(select(Run).where(Run.status.in_(ACTIVE)).order_by(Run.id.desc()))


@router.get("", response_class=HTMLResponse)
def runs_page(request: Request, db: Session = Depends(get_db)):
    runs = db.scalars(select(Run).order_by(Run.id.desc()).limit(50)).all()
    due = db.execute(text("""SELECT
        count(*) FILTER (WHERE dns_state IS NULL) AS never,
        count(*) FILTER (WHERE dns_state IS NOT NULL) AS checked
        FROM domains WHERE norm_status='OK'""")).mappings().one()
    avail_due = db.execute(text("""SELECT
        count(*) FILTER (WHERE avail_checked_at IS NULL) AS never,
        count(*) FILTER (WHERE avail_checked_at IS NOT NULL) AS checked
        FROM domains WHERE norm_status='OK' AND prefilter_state='PASS'""")).mappings().one()
    return templates.TemplateResponse(request, "runs.html", {
        "runs": runs, "active": active_run(db), "due": due, "avail_due": avail_due,
        "services": services_state(db), "nav": "runs"})


def services_state(db: Session):
    return db.execute(text("""SELECT service, open_until, open_until > now() AS paused, failures, last_error,
                                     last_ok_at, last_fail_at, requests_total, throttled_total
                              FROM service_state ORDER BY requests_total DESC""")).mappings().all()


@router.post("/services/reset")
def service_reset(service: str = Form(...), db: Session = Depends(get_db)):
    """Зняти паузу з сервісу вручну (якщо впевнені, що ліміт уже минув)."""
    db.execute(text("UPDATE service_state SET open_until=NULL, failures=0 WHERE service=:s"), {"s": service})
    db.commit()
    return RedirectResponse("/runs#services", status_code=303)


def _start(db: Session, params: dict) -> Run:
    if active_run(db):
        raise HTTPException(409, "Прогін уже йде — дочекайтесь завершення або зупиніть його")
    run = Run(kind="pipeline", status="queued", params=params, stats={})
    db.add(run)
    db.commit()
    tasks.run_pipeline.defer(run_id=run.id)
    return run


@router.post("")
def run_start(force_dns: str = Form(""), only_prefilter: str = Form(""), force_avail: str = Form(""),
              only_avail: str = Form(""), only_ahrefs: str = Form(""), db: Session = Depends(get_db)):
    params = {"force_dns": force_dns == "on", "only_prefilter": only_prefilter == "on",
              "force_avail": force_avail == "on", "only_avail": only_avail == "on"}
    if only_ahrefs == "on":
        params["phase"] = "ahrefs"
    run = _start(db, params)
    return RedirectResponse(f"/runs/{run.id}", status_code=303)


def _ctx(db: Session, run: Run) -> dict:
    prev = db.execute(text("""SELECT id, stats->'funnel' FROM runs WHERE id < :i AND status = 'done'
                              AND stats ? 'funnel' ORDER BY id DESC LIMIT 1"""), {"i": run.id}).first()
    prev_funnel = {f["key"]: f["n"] for f in (prev[1] or [])} if prev else {}
    return {"r": run, "s": run.stats or {}, "REASON_LABELS": REASON_LABELS, "is_active": run.status in ACTIVE,
            "prev_funnel": prev_funnel, "prev_id": prev[0] if prev else None}


@router.get("/indicator", response_class=HTMLResponse)
def run_indicator(request: Request, db: Session = Depends(get_db)):
    """Маленький блок у бічній панелі: чи йде зараз прогін і на якому він етапі."""
    return templates.TemplateResponse(request, "partials/run_indicator.html", {"run": active_run(db)})


@router.get("/{run_id}", response_class=HTMLResponse)
def run_detail(request: Request, run_id: int, db: Session = Depends(get_db)):
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "run_detail.html", {**_ctx(db, run), "nav": "runs"})


@router.get("/{run_id}/live", response_class=HTMLResponse)
def run_live(request: Request, run_id: int, db: Session = Depends(get_db)):
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "partials/run_live.html", _ctx(db, run))


@router.post("/{run_id}/stop")
def run_stop(run_id: int, db: Session = Depends(get_db)):
    run = db.get(Run, run_id)
    if run and run.status in ("queued", "running"):
        run.status = "stopping"
        db.commit()
    return RedirectResponse(f"/runs/{run_id}", status_code=303)


@router.post("/{run_id}/ahrefs")
def run_ahrefs_decision(run_id: int, decision: str = Form(...), db: Session = Depends(get_db)):
    """Підтвердження витрат Ahrefs: approve — тягнути метрики, skip — завершити без Ahrefs."""
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(404)
    if run.status == "confirm" and decision in ("approve", "skip"):
        run.params = {**(run.params or {}), "ahrefs": decision, "phase": "ahrefs"}
        run.status = "queued"
        db.commit()
        tasks.run_pipeline.defer(run_id=run.id)
    return RedirectResponse(f"/runs/{run_id}", status_code=303)


@router.post("/{run_id}/resume")
def run_resume(run_id: int, db: Session = Depends(get_db)):
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(404)
    if run.status in ("paused", "failed"):
        if active_run(db):
            raise HTTPException(409, "Інший прогін уже йде")
        run.status = "queued"
        run.error = None
        db.commit()
        tasks.run_pipeline.defer(run_id=run.id)
    return RedirectResponse(f"/runs/{run_id}", status_code=303)
