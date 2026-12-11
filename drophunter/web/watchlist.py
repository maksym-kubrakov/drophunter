"""Watchlist: домени, що скоро звільняться, і щоденний список видалених .pl від NASK."""
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from drophunter.db import get_db
from drophunter.team import Me, params as team_params, vis
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(prefix="/watchlist", dependencies=[Depends(require_login)])


@router.get("", response_class=HTMLResponse)
def watchlist(request: Request, queued: int = 0, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    tp = team_params(me)
    rows = db.execute(text(f"""
        SELECT d.id, d.name, d.unicode_name, d.suffix, d.max_dr, d.sources_count, d.avail_detail, d.avail_expires_at,
               d.avail_registry_status, d.avail_checked_at, d.avail_source
        FROM domains d WHERE d.avail_status = 'SOON_FREE' AND {vis(me)}
        ORDER BY d.avail_expires_at ASC NULLS LAST, d.max_dr DESC NULLS LAST"""), tp).mappings().all()
    nask = db.execute(text("SELECT value, updated_at FROM settings WHERE key='nask.deleted_last'")).first()
    released = db.execute(text(f"""
        SELECT e.at, d.id, d.name, d.max_dr, d.avail_status, e.details->>'list_date' AS list_date
        FROM domain_events e JOIN domains d ON d.id = e.domain_id
        WHERE e.kind = 'nask_deleted' AND e.at > now() - interval '60 days' AND {vis(me)}
        ORDER BY e.at DESC LIMIT 100"""), tp).mappings().all()
    return templates.TemplateResponse(request, "watchlist.html", {
        "rows": rows, "nask": nask[0] if nask else None, "released": released, "queued": queued, "nav": "watchlist"})


@router.post("/nask")
def nask_now(me: Me = Depends(require_login)):
    from drophunter import tasks
    tasks.nask_deleted.defer(timestamp=int(time.time()), force=True)
    return RedirectResponse("/watchlist?queued=1", status_code=303)
