from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from drophunter.db import get_db
from drophunter.models import Source, SourceGroup
from drophunter.settings_store import get_setting, set_setting
from drophunter.web.deps import require_login
from drophunter.web.templating import templates
from drophunter.web.uploads import _clean_geo

router = APIRouter(prefix="/sources", dependencies=[Depends(require_login)])


def _rows(db: Session):
    return db.execute(text("""
        SELECT s.id, s.domain, s.geo, s.group_id, g.name AS group_name, s.active, s.notes, s.last_export_at,
               (SELECT count(*) FROM links l WHERE l.source_id = s.id) AS links,
               (SELECT count(*) FROM uploads u WHERE u.source_id = s.id) AS uploads
        FROM sources s LEFT JOIN source_groups g ON g.id = s.group_id
        ORDER BY s.geo NULLS LAST, s.domain""")).all()


@router.get("", response_class=HTMLResponse)
def sources_page(request: Request, db: Session = Depends(get_db)):
    groups = db.scalars(select(SourceGroup).order_by(SourceGroup.name)).all()
    group_sizes = dict(db.execute(text("SELECT group_id, count(*) FROM sources GROUP BY 1")).all())
    return templates.TemplateResponse(request, "sources.html", {
        "rows": _rows(db), "groups": groups, "group_sizes": group_sizes,
        "stale_days": int(get_setting(db, "sources.stale_days")), "nav": "sources",
    })


@router.post("/{source_id}", response_class=HTMLResponse)
def source_update(request: Request, source_id: int, geo: str = Form(""), group_id: str = Form(""),
                  active: str = Form(""), notes: str = Form(""), db: Session = Depends(get_db)):
    s = db.get(Source, source_id)
    if s is None:
        raise HTTPException(404)
    s.geo = _clean_geo(geo)
    s.group_id = int(group_id) if group_id.isdigit() else None
    s.active = active == "on"
    s.notes = notes.strip() or None
    db.commit()
    return HTMLResponse('<small class="saved">збережено ✓</small>')


@router.post("/groups/add")
def group_add(name: str = Form(...), db: Session = Depends(get_db)):
    name = name.strip()
    if name:
        db.add(SourceGroup(name=name[:128]))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
    return RedirectResponse("/sources", status_code=303)


@router.post("/groups/{group_id}/delete")
def group_delete(group_id: int, db: Session = Depends(get_db)):
    g = db.get(SourceGroup, group_id)
    if g:
        db.delete(g)
        db.commit()
    return RedirectResponse("/sources", status_code=303)


@router.post("/settings")
def sources_settings(stale_days: int = Form(...), db: Session = Depends(get_db)):
    set_setting(db, "sources.stale_days", max(1, min(stale_days, 3650)))
    return RedirectResponse("/sources", status_code=303)
