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
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(prefix="/results", dependencies=[Depends(require_login)])

PAGE = 100
USER_STATUS = {"working": "В роботі", "later": "Відкласти", "bought": "Куплено", "rejected": "Відхилено"}
TABS = {
    "free": "d.avail_status IN ('AVAILABLE','PREMIUM')",
    "soon": "d.avail_status = 'SOON_FREE'",
    "mine": "d.user_status IS NOT NULL",
    "all": "(d.avail_status IN ('AVAILABLE','PREMIUM','SOON_FREE') OR d.user_status IS NOT NULL "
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
          d.score, d.score_parts, d.badges, d.badge_why, d.user_status, d.notes"""


def _filters(tab: str, badge: str, ustatus: str, q: str, zone: str, min_score: str) -> tuple[str, dict]:
    where, params = ["d.norm_status = 'OK'", TABS.get(tab, TABS["free"])], {}
    if badge in BADGES:
        where.append(":badge = ANY(d.badges)")
        params["badge"] = badge
    if ustatus in USER_STATUS:
        where.append("d.user_status = :us")
        params["us"] = ustatus
    elif ustatus == "none":
        where.append("d.user_status IS NULL")
    elif tab != "mine" and ustatus != "any":
        where.append("d.user_status IS DISTINCT FROM 'rejected'")   # відхилені не заважають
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
                 db: Session = Depends(get_db)):
    tab = tab if tab in TABS else "free"
    w, params = _filters(tab, badge, status, q, zone, min_score)
    page = max(1, page)
    total = db.execute(text(f"SELECT count(*) FROM domains d WHERE {w}"), params).scalar()
    rows = db.execute(text(f"SELECT {COLS} FROM domains d WHERE {w} ORDER BY {SORTS.get(sort, SORTS['score'])} "
                           f"LIMIT {PAGE} OFFSET {(page - 1) * PAGE}"), params).mappings().all()
    counts = {k: db.execute(text(f"SELECT count(*) FROM domains d WHERE d.norm_status='OK' AND {v}"
                                 + ("" if k == "mine" else " AND d.user_status IS DISTINCT FROM 'rejected'"))).scalar()
              for k, v in TABS.items()}
    badge_counts = dict(db.execute(text(f"""SELECT b, count(*) FROM domains d, unnest(d.badges) b
        WHERE {_filters(tab, '', status, '', '', '')[0]} GROUP BY b"""), {}).all())
    zones = db.execute(text(f"""SELECT d.suffix, count(*) FROM domains d WHERE {TABS[tab]} AND d.norm_status='OK'
                                GROUP BY 1 ORDER BY 2 DESC LIMIT 40""")).all()
    f = dict(tab=tab, badge=badge, status=status, q=q, zone=zone, min_score=min_score, sort=sort)
    qs = urlencode({k: v for k, v in f.items() if v and not (k == "tab" and v == "free") and not (k == "sort" and v == "score")})
    no_ahrefs = db.execute(text("""SELECT count(*) FROM domains WHERE avail_status IN ('AVAILABLE','PREMIUM')
                                   AND prefilter_state='PASS' AND ah_fetched_at IS NULL""")).scalar()
    return templates.TemplateResponse(request, "results.html", {
        "rows": rows, "total": total, "page": page, "pages": (total + PAGE - 1) // PAGE, "f": f, "qs": qs,
        "counts": counts, "badge_counts": badge_counts, "zones": zones, "views": get_setting(db, "results.views") or [],
        "USER_STATUS": USER_STATUS, "no_ahrefs": no_ahrefs, "nav": "results"})


@router.get(".csv")
def results_csv(tab: str = "free", badge: str = "", status: str = "", q: str = "", zone: str = "",
                min_score: str = "", sort: str = "score", db: Session = Depends(get_db)):
    w, params = _filters(tab if tab in TABS else "free", badge, status, q, zone, min_score)
    rows = db.execute(text(f"SELECT {COLS} FROM domains d WHERE {w} ORDER BY {SORTS.get(sort, SORTS['score'])}"),
                      params).mappings().all()
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["domain", "score", "badges", "availability", "expires", "ahrefs_dr", "refdomains_dofollow",
                 "refdomains", "traffic", "linked_domains", "csv_dr", "sources", "my_status", "note"])
    for r in rows:
        wr.writerow([r["name"], r["score"], " ".join(BADGES[b] for b in (r["badges"] or []) if b in BADGES),
                     r["avail_status"], r["avail_expires_at"].date() if r["avail_expires_at"] else "",
                     r["ah_dr"], r["ah_refdomains_dofollow"], r["ah_refdomains"], r["ah_traffic"],
                     r["ah_linked_domains"], r["max_dr"], r["sources_count"],
                     USER_STATUS.get(r["user_status"] or "", ""), r["notes"] or ""])
    return StreamingResponse(iter(["﻿" + buf.getvalue()]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": "attachment; filename=drophunter-results.csv"})


def set_user_status(db: Session, ids: list[int], status: str | None, note: str | None = None) -> None:
    for i in ids:
        old = db.execute(text("SELECT user_status FROM domains WHERE id=:i"), {"i": i}).scalar()
        if old != status:
            db.execute(text("""INSERT INTO domain_events (domain_id, kind, from_state, to_state)
                               VALUES (:i, 'user', :a, :b)"""), {"i": i, "a": old, "b": status})
        db.execute(text("UPDATE domains SET user_status=:s, user_status_at=now() WHERE id=:i"), {"s": status, "i": i})
        if note is not None:
            db.execute(text("UPDATE domains SET notes=:n WHERE id=:i"), {"n": note.strip() or None, "i": i})
    db.commit()


@router.post("/bulk")
async def results_bulk(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    ids = [int(x) for x in form.getlist("ids") if str(x).isdigit()]
    action = str(form.get("action", ""))
    back = str(form.get("back", "")) or "/results"
    if ids and (action in USER_STATUS or action == "clear"):
        set_user_status(db, ids, None if action == "clear" else action)
    return RedirectResponse(back if back.startswith("/results") else "/results", status_code=303)


@router.post("/views")
def view_save(name: str = Form(...), qs: str = Form(""), db: Session = Depends(get_db)):
    views = [v for v in (get_setting(db, "results.views") or []) if v.get("name") != name.strip()]
    if name.strip():
        views.append({"name": name.strip()[:40], "qs": qs[:500]})
    set_setting(db, "results.views", views)
    return RedirectResponse("/results?" + qs, status_code=303)


@router.post("/views/delete")
def view_delete(name: str = Form(...), db: Session = Depends(get_db)):
    set_setting(db, "results.views", [v for v in (get_setting(db, "results.views") or []) if v.get("name") != name])
    return RedirectResponse("/results", status_code=303)


@router.post("/rescore")
def rescore(db: Session = Depends(get_db)):
    s = all_settings(db)
    with pg_connect() as conn:
        conn.autocommit = True
        scoring.rescore(conn, s)
    return RedirectResponse("/results?rescored=1", status_code=303)
