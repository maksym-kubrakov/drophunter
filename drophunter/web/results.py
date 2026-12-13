"""«Результати» (M4): вільні й «скоро звільняться» домени зі скором, плашками й ручними статусами."""
from __future__ import annotations

import csv
import io
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from drophunter import scoring
from drophunter.db import get_db, pg_connect
from drophunter.scoring import BADGES
from drophunter.settings_store import all_settings, get_setting, set_setting
from drophunter.team import TEAM_STATUS, Me, params as team_params, ud_join, vis
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(prefix="/results", dependencies=[Depends(require_login)])

PAGE = 100
USER_STATUS = {"working": "В роботі", "later": "Відкласти", "bought": "Куплено", "rejected": "Відхилено"}
TABS = {
    "free": "d.avail_status IN ('AVAILABLE','PREMIUM')",
    "soon": "d.avail_status = 'SOON_FREE'",
    "mine": "ud.status IS NOT NULL",
    "all": "(d.avail_status IN ('AVAILABLE','PREMIUM','SOON_FREE') OR ud.status IS NOT NULL "
           "OR 'intercepted' = ANY(d.badges))",
}
SORTS = {
    "score": "d.score DESC NULLS LAST, d.ah_dr DESC NULLS LAST, d.max_dr DESC NULLS LAST",
    "dr": "coalesce(d.ah_dr, d.max_dr) DESC NULLS LAST, d.score DESC NULLS LAST",
    "rd": "d.ah_refdomains_dofollow DESC NULLS LAST, d.score DESC NULLS LAST",
    "traffic": "d.ah_traffic DESC NULLS LAST, d.score DESC NULLS LAST",
    "expires": "d.avail_expires_at ASC NULLS LAST, d.score DESC NULLS LAST",
    "name": "d.name",
}
COLS = """d.id, d.name, d.unicode_name, d.suffix, d.max_dr, d.sources_count, d.avail_status, d.avail_expires_at,
          d.ah_dr, d.ah_refdomains, d.ah_refdomains_dofollow, d.ah_traffic, d.ah_linked_domains, d.ah_fetched_at,
          d.score, d.score_parts, d.badges, d.badge_why, ud.status AS user_status, ud.note AS notes,
          """ + TEAM_STATUS + " AS team_status"


def _from(me: Me) -> str:
    return f"domains d {ud_join()}"


def _filters(me: Me, tab: str, badge: str, ustatus: str, q: str, zone: str, min_score: str) -> tuple[str, dict]:
    where, params = ["d.norm_status = 'OK'", TABS.get(tab, TABS["free"]), vis(me)], team_params(me)
    if badge in BADGES:
        where.append(":badge = ANY(d.badges)")
        params["badge"] = badge
    if ustatus in USER_STATUS:
        where.append("ud.status = :us")
        params["us"] = ustatus
    elif ustatus == "none":
        where.append("ud.status IS NULL")
    elif tab != "mine" and ustatus != "any":
        where.append("ud.status IS DISTINCT FROM 'rejected'")   # відхилені не заважають
    if q.strip():
        where.append("(d.name ILIKE :q OR d.unicode_name ILIKE :q)")
        params["q"] = f"%{q.strip().lower()}%"
    if zone:
        where.append("d.suffix = :zone")
        params["zone"] = zone
    if min_score.isdigit():
        where.append("d.score >= :ms")
        params["ms"] = int(min_score)
    return " AND ".join(where), params


@router.get("", response_class=HTMLResponse)
def results_page(request: Request, tab: str = "free", badge: str = "", status: str = "", q: str = "",
                 zone: str = "", min_score: str = "", sort: str = "score", page: int = 1,
                 me: Me = Depends(require_login), db: Session = Depends(get_db)):
    tab = tab if tab in TABS else "free"
    w, params = _filters(me, tab, badge, status, q, zone, min_score)
    page = max(1, page)
    fr = _from(me)
    total = db.execute(text(f"SELECT count(*) FROM {fr} WHERE {w}"), params).scalar()
    rows = db.execute(text(f"SELECT {COLS} FROM {fr} WHERE {w} ORDER BY {SORTS.get(sort, SORTS['score'])} "
                           f"LIMIT {PAGE} OFFSET {(page - 1) * PAGE}"), params).mappings().all()
    tp = team_params(me)
    counts = {k: db.execute(text(f"SELECT count(*) FROM {fr} WHERE d.norm_status='OK' AND {v} AND {vis(me)}"
                                 + ("" if k == "mine" else " AND ud.status IS DISTINCT FROM 'rejected'")), tp).scalar()
              for k, v in TABS.items()}
    bw, bp = _filters(me, tab, '', status, '', '', '')
    badge_counts = dict(db.execute(text(f"""SELECT b, count(*) FROM {fr}, unnest(d.badges) b
        WHERE {bw} GROUP BY b"""), bp).all())
    zones = db.execute(text(f"""SELECT d.suffix, count(*) FROM {fr} WHERE {TABS[tab]} AND d.norm_status='OK' AND {vis(me)}
                                GROUP BY 1 ORDER BY 2 DESC LIMIT 40"""), tp).all()
    f = dict(tab=tab, badge=badge, status=status, q=q, zone=zone, min_score=min_score, sort=sort)
    qs = urlencode({k: v for k, v in f.items() if v and not (k == "tab" and v == "free") and not (k == "sort" and v == "score")})
    no_ahrefs = db.execute(text(f"""SELECT count(*) FROM domains d WHERE d.avail_status IN ('AVAILABLE','PREMIUM')
                                   AND d.prefilter_state='PASS' AND d.ah_fetched_at IS NULL AND {vis(me)}"""), tp).scalar()
    return templates.TemplateResponse(request, "results.html", {
        "rows": rows, "total": total, "page": page, "pages": (total + PAGE - 1) // PAGE, "f": f, "qs": qs,
        "counts": counts, "badge_counts": badge_counts, "zones": zones, "views": _views(db, me),
        "USER_STATUS": USER_STATUS, "no_ahrefs": no_ahrefs, "nav": "results",
        "has_ahrefs": any(r["ah_fetched_at"] for r in rows), "show_avail": tab != "free"})


@router.get(".csv")
def results_csv(tab: str = "free", badge: str = "", status: str = "", q: str = "", zone: str = "",
                min_score: str = "", sort: str = "score", me: Me = Depends(require_login),
                db: Session = Depends(get_db)):
    w, params = _filters(me, tab if tab in TABS else "free", badge, status, q, zone, min_score)
    rows = db.execute(text(f"SELECT {COLS} FROM {_from(me)} WHERE {w} ORDER BY {SORTS.get(sort, SORTS['score'])}"),
                      params).mappings().all()
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["domain", "score", "badges", "availability", "expires", "ahrefs_dr", "refdomains_dofollow",
                 "refdomains", "traffic", "linked_domains", "csv_dr", "sources", "my_status", "note", "team"])
    for r in rows:
        wr.writerow([r["name"], r["score"], " ".join(BADGES[b] for b in (r["badges"] or []) if b in BADGES),
                     r["avail_status"], r["avail_expires_at"].date() if r["avail_expires_at"] else "",
                     r["ah_dr"], r["ah_refdomains_dofollow"], r["ah_refdomains"], r["ah_traffic"],
                     r["ah_linked_domains"], r["max_dr"], r["sources_count"],
                     USER_STATUS.get(r["user_status"] or "", ""), r["notes"] or "", r["team_status"] or ""])
    return StreamingResponse(iter(["﻿" + buf.getvalue()]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": "attachment; filename=drophunter-results.csv"})


def set_user_status(db: Session, me: Me, ids: list[int], status: str | None, note: str | None = None) -> None:
    """Особистий статус користувача. Лише для доменів, які він бачить."""
    tp = team_params(me)
    for i in ids:
        if not db.execute(text(f"SELECT 1 FROM domains d WHERE d.id=:i AND {vis(me)}"), {**tp, "i": i}).first():
            continue
        old = db.execute(text("SELECT status FROM user_domains WHERE user_id=:uid AND domain_id=:i"),
                         {**tp, "i": i}).scalar()
        if old != status:
            db.execute(text("""INSERT INTO domain_events (domain_id, kind, from_state, to_state, user_id)
                               VALUES (:i, 'user', :a, :b, :uid)"""), {**tp, "i": i, "a": old, "b": status})
        db.execute(text("""INSERT INTO user_domains (user_id, domain_id, status, status_at, note)
                           VALUES (:uid, :i, :s, now(), :n)
                           ON CONFLICT (user_id, domain_id) DO UPDATE SET
                             status = EXCLUDED.status,
                             status_at = CASE WHEN user_domains.status IS DISTINCT FROM EXCLUDED.status
                                              THEN now() ELSE user_domains.status_at END,
                             note = CASE WHEN :keep_note THEN user_domains.note ELSE EXCLUDED.note END"""),
                   {**tp, "i": i, "s": status, "n": (note or "").strip() or None, "keep_note": note is None})
    db.execute(text("DELETE FROM user_domains WHERE user_id=:uid AND status IS NULL AND note IS NULL"), tp)
    db.commit()


@router.post("/bulk")
async def results_bulk(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    form = await request.form()
    ids = [int(x) for x in form.getlist("ids") if str(x).isdigit()]
    action = str(form.get("action", ""))
    back = str(form.get("back", "")) or "/results"
    if ids and (action in USER_STATUS or action == "clear"):
        set_user_status(db, me, ids, None if action == "clear" else action)
    return RedirectResponse(back if back.startswith("/results") else "/results", status_code=303)


def _views_key(me: Me) -> str:
    return f"results.views.u{me.id}"


def _views(db: Session, me: Me) -> list:
    return get_setting(db, _views_key(me)) or []


@router.post("/views")
def view_save(name: str = Form(...), qs: str = Form(""), me: Me = Depends(require_login),
              db: Session = Depends(get_db)):
    views = [v for v in _views(db, me) if v.get("name") != name.strip()]
    if name.strip():
        views.append({"name": name.strip()[:40], "qs": qs[:500]})
    set_setting(db, _views_key(me), views)
    return RedirectResponse("/results?" + qs, status_code=303)


@router.post("/views/delete")
def view_delete(name: str = Form(...), me: Me = Depends(require_login), db: Session = Depends(get_db)):
    set_setting(db, _views_key(me), [v for v in _views(db, me) if v.get("name") != name])
    return RedirectResponse("/results", status_code=303)


@router.post("/rescore")
def rescore(db: Session = Depends(get_db)):
    s = all_settings(db)
    with pg_connect() as conn:
        conn.autocommit = True
        scoring.rescore(conn, s)
    return RedirectResponse("/results?rescored=1", status_code=303)
