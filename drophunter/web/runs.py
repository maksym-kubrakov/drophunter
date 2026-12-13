from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from drophunter import tasks
from drophunter.db import get_db
from drophunter.models import Run
from drophunter.pipeline.prefilter import REASON_LABELS
from drophunter.importer.normalize import OK as NORM_OK, normalize
from drophunter.team import Me, params as team_params, src_vis, vis
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(prefix="/runs", dependencies=[Depends(require_login)])

ACTIVE = ("queued", "running", "stopping", "confirm")


def active_run(db: Session) -> Run | None:
    return db.scalar(select(Run).where(Run.status.in_(ACTIVE)).order_by(Run.id.desc()))


@router.get("", response_class=HTMLResponse)
def runs_page(request: Request, error: str = "", me: Me = Depends(require_login), db: Session = Depends(get_db)):
    tp = team_params(me)
    runs = db.execute(text("""SELECT r.*, coalesce(u.display_name, u.username) AS who FROM runs r
                              LEFT JOIN users u ON u.id = r.user_id ORDER BY r.id DESC LIMIT 50""")).mappings().all()
    due = db.execute(text(f"""SELECT
        count(*) FILTER (WHERE d.dns_state IS NULL) AS never,
        count(*) FILTER (WHERE d.dns_state IS NOT NULL) AS checked
        FROM domains d WHERE d.norm_status='OK' AND {vis(me)}"""), tp).mappings().one()
    avail_due = db.execute(text(f"""SELECT
        count(*) FILTER (WHERE d.avail_checked_at IS NULL) AS never,
        count(*) FILTER (WHERE d.avail_checked_at IS NOT NULL) AS checked,
        min(d.avail_checked_at) AS oldest
        FROM domains d WHERE d.norm_status='OK' AND d.prefilter_state='PASS' AND {vis(me)}"""), tp).mappings().one()
    srcs = db.execute(text(f"""SELECT s.id, s.domain, s.geo, (SELECT count(*) FROM links l WHERE l.source_id = s.id) AS n
                               FROM sources s WHERE {src_vis(me)} ORDER BY s.geo NULLS LAST, s.domain"""), tp).mappings().all()
    geos = db.execute(text(f"""SELECT g AS geo, count(*) AS n FROM sources s, unnest(string_to_array(s.geo, ',')) g
                               WHERE {src_vis(me)} GROUP BY 1 ORDER BY 2 DESC, 1"""), tp).mappings().all()
    return templates.TemplateResponse(request, "runs.html", {
        "runs": runs, "active": active_run(db), "due": due, "avail_due": avail_due, "srcs": srcs, "geos": geos,
        "error": error, "services": services_state(db), "nav": "runs"})


def services_state(db: Session):
    return db.execute(text("""SELECT service, open_until, open_until > now() AS paused, failures, last_error,
                                     last_ok_at, last_fail_at, requests_total, throttled_total
                              FROM service_state ORDER BY requests_total DESC""")).mappings().all()


@router.post("/services/reset")
def service_reset(service: str = Form(...), me: Me = Depends(require_login), db: Session = Depends(get_db)):
    """Зняти паузу з сервісу вручну (якщо впевнені, що ліміт уже минув)."""
    db.execute(text("UPDATE service_state SET open_until=NULL, failures=0 WHERE service=:s"), {"s": service})
    db.commit()
    return RedirectResponse("/runs#services", status_code=303)


def _start(db: Session, params: dict, me: Me | None = None) -> Run:
    if active_run(db):
        raise HTTPException(409, "Прогін уже йде — дочекайтесь завершення або зупиніть його")
    run = Run(kind="pipeline", status="queued", params=params, stats={}, user_id=me.id if me else None)
    db.add(run)
    db.commit()
    tasks.run_pipeline.defer(run_id=run.id)
    return run


SCOPE_KINDS = {"due": "Нове й те, що пора перевірити", "all": "Усе заново", "source": "Джерело",
               "geo": "ГЕО", "names": "Конкретні домени"}
MAX_NAMES = 5000


def _err(msg: str) -> RedirectResponse:
    from urllib.parse import quote
    return RedirectResponse(f"/runs?error={quote(msg)}#new", status_code=303)


@router.post("")
async def run_start(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    form = await request.form()
    on = lambda k: form.get(k) == "on"  # noqa: E731
    kind = str(form.get("scope", "due"))
    kind = kind if kind in SCOPE_KINDS else "due"
    force = (on("force") and kind in ("source", "geo")) or kind == "all"
    params = {"force_dns": on("force_dns") or force, "only_prefilter": on("only_prefilter"),
              "force_avail": on("force_avail") or force, "only_avail": on("only_avail")}
    scope: dict = {"kind": kind, "user": None if me.team else me.id}
    tp = team_params(me)
    if kind == "source":
        ids = [int(x) for x in form.getlist("sources") if str(x).isdigit()]
        ids = [r[0] for r in db.execute(text(f"SELECT s.id FROM sources s WHERE s.id = ANY(:ids) AND {src_vis(me)}"),
                                        {**tp, "ids": ids}).all()]
        if not ids:
            return _err("Оберіть хоча б одне джерело")
        scope["sources"] = ids
        names = db.execute(text("SELECT domain FROM sources WHERE id = ANY(:ids) ORDER BY domain"), {"ids": ids}).scalars().all()
        scope["label"] = "Джерела: " + ", ".join(names[:5]) + (f" і ще {len(names) - 5}" if len(names) > 5 else "")
    elif kind == "geo":
        geo = [g.strip().upper() for g in form.getlist("geo") if str(g).strip()]
        if not geo:
            return _err("Оберіть ГЕО")
        scope["geo"], scope["label"] = geo, "ГЕО: " + ", ".join(geo)
    elif kind == "names":
        raw = [x for x in str(form.get("names", "")).replace(",", "\n").split() if x.strip()][:MAX_NAMES]
        wanted = {n.name for n in map(normalize, raw) if n.status == NORM_OK}
        found = db.execute(text(f"SELECT d.name FROM domains d WHERE d.name = ANY(:n) AND {vis(me)}"),
                           {**tp, "n": list(wanted)}).scalars().all()
        if not found:
            return _err("Жодного з цих доменів немає серед ваших — спершу завантажте вигрузку з ними")
        scope["names"] = sorted(found)
        scope["label"] = f"Конкретні домени: {len(found)}" + (f" (не знайдено серед ваших: {len(wanted) - len(found)})"
                                                            if len(wanted) > len(found) else "")
        params.update(force_dns=True, force_avail=True)
    elif kind == "all":
        scope["label"] = "Усі сайти команди заново" if me.team else "Усі мої сайти заново"
    if kind in ("source", "geo", "names") and not me.team:
        scope["label"] += " · лише мої сайти"
    params["scope"] = scope
    if on("only_ahrefs"):
        params["phase"] = "ahrefs"
    run = _start(db, params, me)
    return RedirectResponse(f"/runs/{run.id}", status_code=303)


def _ctx(db: Session, run: Run) -> dict:
    prev = db.execute(text("""SELECT id, stats->'funnel' FROM runs WHERE id < :i AND status = 'done'
                              AND stats ? 'funnel' ORDER BY id DESC LIMIT 1"""), {"i": run.id}).first()
    prev_funnel = {f["key"]: f["n"] for f in (prev[1] or [])} if prev else {}
    return {"r": run, "s": run.stats or {}, "REASON_LABELS": REASON_LABELS, "is_active": run.status in ACTIVE,
            "prev_funnel": prev_funnel, "prev_id": prev[0] if prev else None}


@router.get("/indicator", response_class=HTMLResponse)
def run_indicator(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    """Маленький блок у бічній панелі: чи йде зараз прогін і на якому він етапі."""
    return templates.TemplateResponse(request, "partials/run_indicator.html", {"run": active_run(db)})


@router.get("/{run_id}", response_class=HTMLResponse)
def run_detail(request: Request, run_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "run_detail.html", {**_ctx(db, run), "nav": "runs"})


@router.get("/{run_id}/live", response_class=HTMLResponse)
def run_live(request: Request, run_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "partials/run_live.html", _ctx(db, run))


@router.post("/{run_id}/stop")
def run_stop(run_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    run = db.get(Run, run_id)
    if run and run.status in ("queued", "running"):
        run.status = "stopping"
        db.commit()
    return RedirectResponse(f"/runs/{run_id}", status_code=303)


@router.post("/{run_id}/ahrefs")
def run_ahrefs_decision(run_id: int, decision: str = Form(...), me: Me = Depends(require_login), db: Session = Depends(get_db)):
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
def run_resume(run_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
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
