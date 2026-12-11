from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from drophunter.db import get_db
from drophunter.models import Source, SourceGroup
from drophunter.settings_store import get_setting, set_setting
from drophunter.team import Me, params as team_params, src_vis
from drophunter.web.deps import require_login
from drophunter.web.templating import templates
from drophunter.web.uploads import _clean_geo

router = APIRouter(prefix="/sources", dependencies=[Depends(require_login)])


def _rows(db: Session, me: Me):
    return db.execute(text(f"""
        SELECT s.id, s.domain, s.geo, s.group_id, g.name AS group_name, s.active, s.notes, s.last_export_at,
               (SELECT count(*) FROM links l WHERE l.source_id = s.id) AS links,
               (SELECT count(*) FROM uploads u WHERE u.source_id = s.id) AS uploads
        , (SELECT string_agg(coalesce(u.display_name, u.username), ', ') FROM user_sources us JOIN users u ON u.id = us.user_id
             WHERE us.source_id = s.id) AS owners
        FROM sources s LEFT JOIN source_groups g ON g.id = s.group_id
        WHERE {src_vis(me)}
        ORDER BY s.geo NULLS LAST, s.domain"""), team_params(me)).all()


def network_hints(db: Session, me: Me) -> list[dict]:
    """Підказки «можлива мережа видань»: джерела з однаковим набором NS або спільною IP-адресою.
    Однакова пара NS у Cloudflare (напр. ada/bob.ns.cloudflare.com) = один акаунт — сильний сигнал."""
    rows = db.execute(text(f"SELECT s.id, s.domain, s.group_id, s.dns_info FROM sources s "
                           f"WHERE s.dns_info IS NOT NULL AND {src_vis(me)}"), team_params(me)).all()
    by_key: dict[tuple, list] = {}
    for r in rows:
        info = r.dns_info or {}
        if info.get("ns"):
            by_key.setdefault(("NS", ", ".join(info["ns"])), []).append(r)
        for ip in info.get("a") or []:
            by_key.setdefault(("IP", ip), []).append(r)
    hints, seen = [], set()
    for (kind, val), members in sorted(by_key.items(), key=lambda kv: -len(kv[1])):
        ids = frozenset(m.id for m in members)
        if len(ids) < 2 or ids in seen:
            continue
        seen.add(ids)
        groups = {m.group_id for m in members}
        hints.append({"kind": kind, "value": val, "members": members,
                      "already": len(groups) == 1 and None not in groups})
    return hints[:30]


@router.post("/groups/from-hint")
async def group_from_hint(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    name = str(form.get("name", "")).strip()[:128]
    ids = [int(x) for x in form.getlist("source_ids") if str(x).isdigit()]
    if name and ids:
        g = db.scalar(select(SourceGroup).where(SourceGroup.name == name))
        if g is None:
            g = SourceGroup(name=name)
            db.add(g)
            db.flush()
        for s in db.scalars(select(Source).where(Source.id.in_(ids))).all():
            s.group_id = g.id
        db.commit()
    return RedirectResponse("/sources", status_code=303)


@router.get("", response_class=HTMLResponse)
def sources_page(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    groups = db.scalars(select(SourceGroup).order_by(SourceGroup.name)).all()
    group_sizes = dict(db.execute(text("SELECT group_id, count(*) FROM sources GROUP BY 1")).all())
    return templates.TemplateResponse(request, "sources.html", {
        "rows": _rows(db, me), "groups": groups, "group_sizes": group_sizes,
        "stale_days": int(get_setting(db, "sources.stale_days")), "nav": "sources",
        "hints": network_hints(db, me),
    })


@router.post("/{source_id}", response_class=HTMLResponse)
def source_update(request: Request, source_id: int, geo: str = Form(""), group_id: str = Form(""),
                  active: str = Form(""), notes: str = Form(""), me: Me = Depends(require_login),
                  db: Session = Depends(get_db)):
    s = db.get(Source, source_id)
    mine = db.execute(text("SELECT 1 FROM user_sources WHERE user_id=:u AND source_id=:s"),
                      {"u": me.id, "s": source_id}).first()
    if s is None or not (mine or me.is_admin):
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
