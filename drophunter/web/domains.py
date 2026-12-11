"""Перегляд «всесвіту» доменів (у M4 тут з'явиться повноцінний екран «Результати»)."""
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from drophunter.db import get_db
from drophunter.pipeline.prefilter import REASON_LABELS
from drophunter.team import Me, params as team_params, src_vis, vis
from drophunter.zones import DNS_STATES
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

router = APIRouter(prefix="/domains", dependencies=[Depends(require_login)])

PAGE = 100
SORTS = {
    "dr": "d.max_dr DESC NULLS LAST, d.sources_count DESC, d.name",
    "sources": "d.sources_count DESC, d.max_dr DESC NULLS LAST, d.name",
    "name": "d.name",
    "new": "d.id DESC",
    "expires": "d.avail_expires_at ASC NULLS LAST, d.max_dr DESC NULLS LAST",
}
AVAIL_FILTERS = {
    "free": "d.avail_status IN ('AVAILABLE','PREMIUM')",
    "soon": "d.avail_status = 'SOON_FREE'",
    "taken": "d.avail_status = 'TAKEN'",
    "reserved": "d.avail_status = 'RESERVED'",
    "unknown": "d.avail_status = 'UNKNOWN'",
    "checked": "d.avail_status IS NOT NULL",
    "unchecked": "d.avail_status IS NULL AND d.prefilter_state = 'PASS'",
}


@router.get("", response_class=HTMLResponse)
def domains_page(request: Request, q: str = "", status: str = "OK", zone: str = "", min_dr: str = "",
                 min_sources: str = "", source_id: str = "", sort: str = "dr", page: int = 1,
                 dns: str = "", pf: str = "", reason: str = "", avail: str = "",
                 me: Me = Depends(require_login), db: Session = Depends(get_db)):
    where, params = [vis(me)], team_params(me)
    tp = team_params(me)
    if dns == "checked":
        where.append("d.dns_state IS NOT NULL AND d.dns_state <> 'ERROR'")
    elif dns == "dead":
        where.append("d.dns_state IN ('NXDOMAIN','NO_NS','SERVFAIL')")
    elif dns == "candidate":
        where.append("d.dns_candidate")
    elif dns == "never":
        where.append("d.dns_state IS NULL")
    elif dns in DNS_STATES:
        where.append("d.dns_state = :dns")
        params["dns"] = dns
    if pf in ("PASS", "FAIL", "BIN"):
        where.append("d.prefilter_state = :pf")
        params["pf"] = pf
    elif pf == "all":
        where.append("d.prefilter_state IS NOT NULL")
    if avail in AVAIL_FILTERS:
        where.append(AVAIL_FILTERS[avail])
    if reason and reason.isidentifier():
        where.append("EXISTS (SELECT 1 FROM unnest(d.prefilter_reasons) r WHERE r LIKE :reason)")
        params["reason"] = f"{reason}|%"
    if status in ("OK", "INVALID", "EXCLUDED", "SKIPPED"):
        where.append("d.norm_status = :status")
        params["status"] = status
    if q.strip():
        where.append("(d.name ILIKE :q OR d.unicode_name ILIKE :q)")
        params["q"] = f"%{q.strip().lower()}%"
    if zone:
        where.append("d.suffix = :zone")
        params["zone"] = zone
    if min_dr.replace(".", "", 1).isdigit():
        where.append("d.max_dr >= :min_dr")
        params["min_dr"] = float(min_dr)
    if min_sources.isdigit():
        where.append("d.sources_count >= :min_sources")
        params["min_sources"] = int(min_sources)
    if source_id.isdigit():
        where.append("EXISTS (SELECT 1 FROM links l WHERE l.domain_id = d.id AND l.source_id = :sid)")
        params["sid"] = int(source_id)
    w = " AND ".join(where)
    page = max(1, page)
    total = db.execute(text(f"SELECT count(*) FROM domains d WHERE {w}"), params).scalar()
    rows = db.execute(text(
        f"SELECT d.id, d.name, d.unicode_name, d.suffix, d.norm_status, d.norm_reason, d.max_dr, "
        f"d.sources_count, d.created_at, d.dns_state, d.dns_checked_at, d.dns_candidate, "
        f"d.prefilter_state, d.prefilter_reasons, d.avail_status, d.avail_detail, d.avail_checked_at, "
        f"d.avail_expires_at FROM domains d WHERE {w} ORDER BY {SORTS.get(sort, SORTS['dr'])} "
        f"LIMIT {PAGE} OFFSET :off"), {**params, "off": (page - 1) * PAGE}).all()
    zones = db.execute(text(
        f"SELECT d.suffix, count(*) FROM domains d WHERE d.norm_status='OK' AND d.suffix IS NOT NULL AND {vis(me)} "
        "GROUP BY 1 ORDER BY 2 DESC LIMIT 60"), tp).all()
    srcs = db.execute(text(f"SELECT s.id, s.domain FROM sources s WHERE {src_vis(me)} ORDER BY s.domain"), tp).all()
    counts = db.execute(text(f"""SELECT
        count(*) FILTER (WHERE prefilter_state = 'PASS') AS pass,
        count(*) FILTER (WHERE dns_candidate) AS cand,
        count(*) FILTER (WHERE prefilter_state = 'FAIL') AS fail,
        count(*) FILTER (WHERE prefilter_state = 'BIN') AS bin,
        count(*) FILTER (WHERE norm_status = 'OK') AS ok,
        count(*) FILTER (WHERE avail_status IN ('AVAILABLE','PREMIUM')) AS free,
        count(*) FILTER (WHERE avail_status = 'SOON_FREE') AS soon,
        count(*) FILTER (WHERE avail_status = 'UNKNOWN') AS unknown
        FROM domains d WHERE {vis(me)}"""), tp).mappings().one()
    f = dict(q=q, status=status, zone=zone, min_dr=min_dr, min_sources=min_sources,
             source_id=source_id, sort=sort, dns=dns, pf=pf, reason=reason, avail=avail)
    return templates.TemplateResponse(request, "domains.html", {
        "rows": rows, "total": total, "page": page, "pages": max(1, -(-total // PAGE)),
        "zones": zones, "srcs": srcs, "f": f, "counts": counts, "preset": _preset(f),
        "advanced": sum(bool(f[k]) for k in ("zone", "source_id", "min_dr", "min_sources", "reason"))
                    + (f["avail"] not in ("", "free", "soon", "unknown"))
                    + (f["status"] != "OK") + (f["dns"] not in ("", "candidate")), "nav": "domains", "REASON_LABELS": REASON_LABELS,
    })


def _preset(f: dict) -> str | None:
    """Яка вкладка-пресет відповідає поточним фільтрам (None — власна комбінація)."""
    if f["status"] != "OK":
        return None
    if f["avail"] in ("free", "soon", "unknown"):
        return f["avail"] if not f["dns"] else None
    if f["avail"]:
        return None
    if f["pf"] in ("PASS", "FAIL", "BIN") and not f["dns"]:
        return f["pf"].lower()
    if f["dns"] == "candidate" and not f["pf"]:
        return "cand"
    if not f["dns"] and not f["pf"]:
        return "all"
    return None


def _get_visible(db: Session, me: Me, domain_id: int):
    d = db.execute(text(f"SELECT d.* FROM domains d WHERE d.id=:id AND {vis(me)}"),
                   {**team_params(me), "id": domain_id}).mappings().first()
    if d is None:
        raise HTTPException(404, "Домен не знайдено серед ваших сайтів")
    return d


@router.get("/{domain_id}", response_class=HTMLResponse)
def domain_detail(request: Request, domain_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    d = _get_visible(db, me, domain_id)
    tp = {**team_params(me), "id": domain_id}
    links = db.execute(text(f"""
        SELECT s.id AS source_id, s.domain AS source, s.geo, g.name AS group_name, l.dr, l.links_from_target,
               l.dofollow, l.linked_pages, l.traffic, l.dofollow_ref_domains, l.ahrefs_first_seen,
               l.first_seen_at, l.last_seen_at, l.hosts
        FROM links l JOIN sources s ON s.id = l.source_id LEFT JOIN source_groups g ON g.id = s.group_id
        WHERE l.domain_id = :id AND {src_vis(me)} ORDER BY l.dr DESC NULLS LAST, s.domain"""), tp).mappings().all()
    events = db.execute(text("""SELECT e.at, e.kind, e.from_state, e.to_state, e.run_id,
                                       coalesce(u.display_name, u.username) AS who
                                FROM domain_events e LEFT JOIN users u ON u.id = e.user_id
                                WHERE e.domain_id = :id AND (e.kind <> 'user' OR e.user_id = :uid OR :team)
                                ORDER BY e.at DESC LIMIT 100"""), {**tp, "team": me.team}).mappings().all()
    mine = db.execute(text("SELECT status, status_at, note FROM user_domains WHERE user_id=:uid AND domain_id=:id"),
                      tp).mappings().first() or {}
    team = db.execute(text("""SELECT coalesce(u.display_name, u.username) AS who, ud.status, ud.status_at
                              FROM user_domains ud JOIN users u ON u.id = ud.user_id
                              WHERE ud.domain_id = :id AND ud.user_id <> :uid AND ud.status IN ('working','bought')
                              ORDER BY ud.status_at"""), tp).mappings().all()
    zone = db.execute(text("SELECT wildcard, detail, checked_at FROM zone_state WHERE suffix = :s"),
                      {"s": d["suffix"]}).mappings().first()
    return templates.TemplateResponse(request, "domain_detail.html", {
        "d": d, "links": links, "events": events, "zone": zone, "nav": "domains", **_avail_ctx(db, d),
        "mine": mine, "team": team,
        **_ahrefs_ctx(db, d), "saved": request.query_params.get("saved"),
        "ahrefs_queued": request.query_params.get("ahrefs") == "queued"})


def _ahrefs_ctx(db: Session, d) -> dict:
    from drophunter.ahrefs import conf
    from drophunter.settings_store import all_settings, get_setting
    from drophunter.web.results import USER_STATUS
    s = all_settings(db)
    snaps = db.execute(text("SELECT count(*) FROM ahrefs_snapshots WHERE domain_id=:i"), {"i": d["id"]}).scalar()
    last = get_setting(db, "ahrefs.last_manual") or {}
    return {"ah_key": bool(conf.api_key(s)), "ah_one_cost": conf.batch_cost(1), "ah_snaps": snaps,
            "ah_last": last if d["id"] in (last.get("ids") or []) else {}, "USER_STATUS": USER_STATUS}


def _avail_ctx(db: Session, d, pending_since: str | None = None) -> dict:
    checks = db.execute(text("""SELECT at, service, status, http_code, left(raw, 6000) AS raw FROM avail_checks
                                WHERE domain_id = :id ORDER BY id DESC LIMIT 12"""), {"id": d["id"]}).mappings().all()
    pending = False
    if pending_since:
        from datetime import datetime
        since = datetime.fromisoformat(pending_since)
        pending = d["avail_checked_at"] is None or d["avail_checked_at"] < since
    return {"d": d, "checks": checks, "pending": pending, "pending_since": pending_since}


@router.get("/{domain_id}/avail", response_class=HTMLResponse)
def domain_avail(request: Request, domain_id: int, since: str = "", me: Me = Depends(require_login),
                 db: Session = Depends(get_db)):
    d = _get_visible(db, me, domain_id)
    return templates.TemplateResponse(request, "partials/domain_avail.html", _avail_ctx(db, d, since or None))


@router.post("/{domain_id}/status")
def domain_status(domain_id: int, status: str = Form(""), note: str = Form(""), me: Me = Depends(require_login),
                  db: Session = Depends(get_db)):
    from drophunter.web.results import USER_STATUS, set_user_status
    _get_visible(db, me, domain_id)
    set_user_status(db, me, [domain_id], status if status in USER_STATUS else None, note)
    return RedirectResponse(f"/domains/{domain_id}?saved=1#mine", status_code=303)


@router.post("/{domain_id}/ahrefs")
def domain_ahrefs(domain_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    """Оновити метрики одного домену з Ahrefs (мінімум 50 units — користувач підтверджує в діалозі)."""
    from drophunter import tasks
    from drophunter.settings_store import set_setting
    _get_visible(db, me, domain_id)
    set_setting(db, "ahrefs.last_manual", {"ids": [domain_id], "pending": True})
    tasks.ahrefs_fetch.defer(domain_ids=[domain_id])
    return RedirectResponse(f"/domains/{domain_id}?ahrefs=queued#ahrefs", status_code=303)


@router.post("/{domain_id}/recheck", response_class=HTMLResponse)
def domain_recheck(request: Request, domain_id: int, me: Me = Depends(require_login),
                   db: Session = Depends(get_db)):
    """«Перевірити ще раз зараз»: задача у фоні, блок оновлюється сам, коли прийде відповідь."""
    from datetime import datetime, timezone

    from drophunter import tasks
    d = _get_visible(db, me, domain_id)
    since = datetime.now(timezone.utc).isoformat()
    tasks.check_domains.defer(domain_ids=[domain_id])
    return templates.TemplateResponse(request, "partials/domain_avail.html", _avail_ctx(db, d, since))
