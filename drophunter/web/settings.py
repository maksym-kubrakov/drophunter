import os
import re

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from drophunter import tasks
from drophunter.db import get_db
from drophunter.importer.normalize import normalize
from drophunter.models import SpamPattern
from drophunter.pipeline.prefilter import Pattern, spam_hits
from drophunter.settings_store import DEFAULTS, all_settings, set_setting
from drophunter.web.deps import require_admin
from drophunter.web.templating import templates

router = APIRouter(prefix="/settings", dependencies=[Depends(require_admin)])   # лише адміністратор

# Поля форми: ключ → (підпис, тип, межі)
NUM_FIELDS = {
    "dns.concurrency": ("Паралельних DNS-запитів", int, 1, 2000),
    "dns.timeout": ("Таймаут запиту, с", int, 1, 30),
    "dns.attempts": ("Спроб на домен (для SERVFAIL/таймаутів)", int, 1, 10),
    "dns.ttl_alive_days": ("Живі домени (ALIVE) перевіряти раз на, днів", int, 1, 365),
    "dns.ttl_dead_days": ("Неживі (NXDOMAIN / NO_NS / SERVFAIL) — раз на, днів", int, 1, 365),
    "dns.wildcard_ttl_hours": ("Перевірка wildcard-зон раз на, годин", int, 1, 720),
    "prefilter.min_dr": ("DR з CSV не менше", float, 0, 100),
    "prefilter.min_sources": ("…або джерел не менше", int, 1, 1000),
    "prefilter.min_networks": ("…з різних мереж видань не менше", int, 1, 1000),
    "prefilter.template_min_sources": ("Шаблонне посилання: джерел однієї мережі від", int, 2, 1000),
    "prefilter.template_max_dr": ("…і DR не більше", float, 0, 100),
    "dynadot.batch": ("Dynadot: доменів в одному запиті (звичайний акаунт — 5)", int, 1, 20),
    "ahrefs.budget_run": ("Бюджет на один прогін, units", int, 0, 10_000_000),
    "ahrefs.budget_month": ("Бюджет на місяць, units", int, 0, 100_000_000),
    "ahrefs.cache_days": ("Не тягнути повторно метрики, свіжіші за, днів", int, 1, 365),
    "score.w_dr": ("Вага: DR", float, 0, 100),
    "score.w_rd": ("Вага: dofollow-донори", float, 0, 100),
    "score.w_dofollow": ("Вага: частка dofollow", float, 0, 100),
    "score.w_sources": ("Вага: наші джерела (мережі)", float, 0, 100),
    "score.w_traffic": ("Вага: органічний трафік", float, 0, 100),
    "score.dr_full": ("Повний бал за DR від", float, 1, 100),
    "score.rd_full": ("Повний бал за dofollow-донорів від", float, 1, 1_000_000),
    "score.sources_full": ("Повний бал за мереж-джерел від", float, 1, 1000),
    "score.traffic_full": ("Повний бал за трафік від", float, 1, 100_000_000),
    "score.recommend_min": ("«🟢 Рекомендовано» від скору", int, 0, 100),
    "score.linkfarm_linked": ("Лінкофарм: сам лінкує на доменів від", int, 1, 10_000_000),
    "score.pen_linkfarm": ("…штраф", float, 0, 100),
    "score.dr_inflated_dr": ("Накрутка DR: DR від", float, 0, 100),
    "score.dr_inflated_rd": ("…при dofollow-донорах менше", int, 0, 100000),
    "score.pen_dr_inflated": ("…штраф", float, 0, 100),
    "score.pen_low_dofollow": ("Штраф: dofollow < 25% донорів", float, 0, 100),
    "schedule.every_days": ("Перевіряти всі домени кожні, днів", int, 1, 90),
    "schedule.ahrefs_auto_units": ("Автопрогін: підтверджувати Ahrefs самому, якщо прогноз ≤, units (0 — завжди питати)", int, 0, 1_000_000),
    "schedule.confirm_expire_hours": ("Прогін чекає рішення щодо Ahrefs не довше, годин", int, 1, 240),
    "remind.watchlist_days": ("Нагадати, коли домен з watchlist звільняється протягом, днів", int, 0, 365),
    "remind.later_days": ("«Відкласти» — нагадати через, днів", int, 1, 365),
    "remind.working_days": ("«В роботі» довше, днів — нагадати", int, 1, 365),
    "remind.ahrefs_budget_pct": ("Нагадати, коли витрачено ≥ % місячного бюджету Ahrefs", int, 1, 100),
    "remind.recheck_days": ("Кандидати без повторної перевірки довше, днів — нагадати", int, 1, 365),
    "skip.tranco_top": ("Пропускати сайти з топу Tranco, перших N (0 — не використовувати)", int, 0, 1_000_000),
}


def _zones_list(text: str) -> list[str]:
    return sorted({z.strip().lower().lstrip(".") for z in re.split(r"[,\s]+", text) if z.strip()})


@router.get("", response_class=HTMLResponse)
def settings_page(request: Request, db: Session = Depends(get_db), saved: int = 0):
    from drophunter.ahrefs import conf
    from drophunter.settings_store import get_setting
    from drophunter import schedule
    s = all_settings(db)
    month_used = db.execute(text("""SELECT coalesce(sum(units), 0), count(*) FROM api_usage
                                    WHERE service='ahrefs' AND at >= date_trunc('month', now())""")).one()
    usage = db.execute(text("""SELECT at, units, run_id, details FROM api_usage WHERE service='ahrefs'
                               ORDER BY id DESC LIMIT 15""")).mappings().all()
    ahrefs = {"key_source": conf.key_source(s), "key_tail": (conf.api_key(s) or "")[-4:],
              "row_cost": conf.row_cost(), "fields": conf.load()["fields"], "min_cost": conf.load()["min_cost"],
              "month_used": float(month_used[0]), "month_requests": month_used[1], "usage": usage,
              "limits": get_setting(db, "ahrefs.limits") or {}}
    from drophunter.availability import dynadot as dyn
    dynadot = {"key_source": dyn.key_source(s), "check": get_setting(db, "dynadot.check") or {},
               "last_error": db.execute(text("""SELECT last_error FROM service_state WHERE service='dynadot'
                                                AND last_fail_at > coalesce(last_ok_at, 'epoch')""")).scalar()}
    from drophunter import skiplist
    skip = {"list": "\n".join(s["skip.list"] if s["skip.list"] is not None else skiplist.DEFAULT_LIST),
            "info": get_setting(db, "skip.tranco_info") or {}, "error": s["skip.tranco_error"],
            "total": db.execute(text("SELECT count(*) FROM domains WHERE norm_status='SKIPPED'")).scalar(),
            "popular": db.execute(text("SELECT count(*) FROM popular_domains")).scalar(),
            "sample": db.execute(text("""SELECT name, norm_reason FROM domains WHERE norm_status='SKIPPED'
                                         ORDER BY max_dr DESC NULLS LAST LIMIT 12""")).all()}
    by_geo = "\n".join(f"{g}: {', '.join(z)}" for g, z in sorted((s["prefilter.zones_by_geo"] or {}).items()))
    return templates.TemplateResponse(request, "settings.html", {
        "s": s, "fields": NUM_FIELDS, "defaults": DEFAULTS, "by_geo": by_geo, "saved": saved, "nav": "settings",
        "ahrefs": ahrefs, "dynadot": dynadot, "next_run": schedule.upcoming(
            s, db.execute(text(schedule.LAST_SQL)).scalar()), "skip": skip})


@router.post("")
async def settings_save(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    errors = []
    for key, (label, typ, lo, hi) in NUM_FIELDS.items():
        raw = str(form.get(key, "")).strip().replace(",", ".")
        try:
            v = typ(float(raw)) if typ is int else float(raw)
        except ValueError:
            errors.append(f"{label}: не число")
            continue
        set_setting(db, key, max(lo, min(hi, v)))
    set_setting(db, "prefilter.zones_global", _zones_list(str(form.get("zones_global", ""))))
    set_setting(db, "prefilter.zones_geo_cc", form.get("zones_geo_cc") == "on")
    by_geo = {}
    for line in str(form.get("zones_by_geo", "")).splitlines():
        if ":" in line:
            g, z = line.split(":", 1)
            g = g.strip().upper()
            if re.fullmatch(r"[A-Z0-9_-]{1,16}", g):
                by_geo[g] = _zones_list(z)
    set_setting(db, "prefilter.zones_by_geo", by_geo)
    set_setting(db, "ahrefs.include_soon_free", form.get("ahrefs_include_soon_free") == "on")
    set_setting(db, "schedule.enabled", form.get("schedule_enabled") == "on")
    tm = str(form.get("schedule_time", "")).strip()
    if re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", tm):
        set_setting(db, "schedule.time", tm.zfill(5))
    else:
        errors.append("Час розкладу: формат ГГ:ХХ, напр. 04:00")
    tz = str(form.get("schedule_tz", "")).strip()
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(tz)
        set_setting(db, "schedule.tz", tz)
    except Exception:  # noqa: BLE001
        errors.append(f"Часовий пояс «{tz}» невідомий (приклад: Europe/Kyiv)")
    from drophunter import skiplist
    lines = [ln.strip() for ln in str(form.get("skip_list", "")).splitlines() if ln.strip()]
    bad = skiplist.parse(lines)[3]
    if bad:
        errors.append("Великі сайти: незрозумілі рядки — " + ", ".join(bad[:5])
                      + " (формат: google.* · x.com · *.gov.pl)")
    else:
        set_setting(db, "skip.list", lines)
    dkey = str(form.get("dynadot_api_key", "")).strip()
    if form.get("dynadot_clear_key") == "on":
        set_setting(db, "dynadot.api_key", "")
        set_setting(db, "dynadot.check", {})
    elif dkey:
        set_setting(db, "dynadot.api_key", dkey)
        set_setting(db, "dynadot.check", {})
    new_key = str(form.get("ahrefs_api_key", "")).strip()
    if form.get("ahrefs_clear_key") == "on":
        set_setting(db, "ahrefs.api_key", "")
    elif new_key:
        set_setting(db, "ahrefs.api_key", new_key)
    if errors:
        raise HTTPException(400, "; ".join(errors))
    tasks._apply_skip()
    from drophunter import scoring
    from drophunter.db import pg_connect
    with pg_connect() as conn:          # ваги скору могли змінитись — перерахувати одразу (без зовнішніх запитів)
        conn.autocommit = True
        scoring.rescore(conn, all_settings(db))
    return RedirectResponse("/settings?saved=1", status_code=303)


@router.post("/skip/tranco")
def skip_tranco():
    """Завантажити свіжий рейтинг Tranco (публічний безкоштовний список, ≈ 8 МБ) у фоні."""
    tasks.tranco_refresh.defer()
    return RedirectResponse("/settings?saved=4#skip", status_code=303)


@router.post("/ahrefs/check")
def ahrefs_check(db: Session = Depends(get_db)):
    """Безкоштовна перевірка ключа й залишку units (subscription-info/limits-and-usage)."""
    import asyncio
    from datetime import datetime, timezone

    from drophunter.ahrefs import conf, stage
    key = conf.api_key(all_settings(db))
    if not key:
        res = {"error": "Ключ не задано"}
    else:
        try:
            res = asyncio.run(stage.limits_and_usage(key))
        except Exception as e:  # noqa: BLE001
            res = {"error": f"{type(e).__name__}: {e}"[:300]}
    res["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    set_setting(db, "ahrefs.limits", res)
    return RedirectResponse("/settings?saved=3#ahrefs", status_code=303)


@router.post("/dynadot/check")
def dynadot_check(db: Session = Depends(get_db)):
    """Один безкоштовний пошук (2 відомі домени), щоб переконатися, що ключ працює."""
    import asyncio
    from datetime import datetime, timezone

    from drophunter.availability import dynadot as dyn
    from drophunter.availability.net import Net

    key = os.environ.get("DYNADOT_API_KEY", "").strip() or str(all_settings(db).get("dynadot.api_key") or "").strip()

    async def probe():
        async with Net() as net:
            r = await net.get(dyn.request_url(["google.com", "google.pl"]),
                              headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
        if r.code in (401, 403):
            return {"error": f"Dynadot не прийняв ключ (HTTP {r.code}). Перевірте, що вставлено API Key, а не Secret, "
                             "і що доступ до API увімкнено в акаунті."}
        if r.code != 200:
            return {"error": f"Dynadot відповів HTTP {r.code}: {r.text[:200]}"}
        found = dyn.parse(r.text)
        if not found:
            return {"error": f"Незрозуміла відповідь Dynadot: {r.text[:200]}"}
        bad = [n for n, it in found.items() if it.get("details_error_message")]
        note = "· .pl: " + ("не підтримується цим акаунтом" if "google.pl" in bad else "підтримується")
        return {"ok": True, "note": note}

    if not key:
        res = {"error": "Ключ не задано"}
    else:
        try:
            res = asyncio.run(probe())
        except Exception as e:  # noqa: BLE001
            res = {"error": f"{type(e).__name__}: {e}"[:300]}
    res["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    set_setting(db, "dynadot.check", res)
    return RedirectResponse("/settings?saved=5#dynadot", status_code=303)


@router.post("/renormalize")
def settings_renormalize():
    tasks.renormalize.defer()
    return RedirectResponse("/settings?saved=2", status_code=303)


# ---------- спам-словник ----------

@router.get("/spam", response_class=HTMLResponse)
def spam_page(request: Request, db: Session = Depends(get_db), error: str = ""):
    rows = db.scalars(select(SpamPattern).order_by(SpamPattern.category, SpamPattern.id)).all()
    return templates.TemplateResponse(request, "spam.html", {"rows": rows, "error": error, "nav": "spam"})


@router.post("/spam/add")
def spam_add(pattern: str = Form(...), kind: str = Form("substring"), category: str = Form("спам"),
             note: str = Form(""), db: Session = Depends(get_db)):
    pattern = pattern.strip().lower() if kind == "substring" else pattern.strip()
    if not pattern:
        return RedirectResponse("/settings/spam", status_code=303)
    if kind == "regex":
        try:
            re.compile(pattern)
        except re.error as e:
            return RedirectResponse(f"/settings/spam?error=Некоректний regex: {e}", status_code=303)
    db.add(SpamPattern(pattern=pattern[:200], kind="regex" if kind == "regex" else "substring",
                       category=(category.strip() or "спам")[:32], note=note.strip() or None))
    db.commit()
    return RedirectResponse("/settings/spam", status_code=303)


@router.post("/spam/{pid}/toggle")
def spam_toggle(pid: int, db: Session = Depends(get_db)):
    p = db.get(SpamPattern, pid)
    if p:
        p.active = not p.active
        db.commit()
    return RedirectResponse("/settings/spam", status_code=303)


@router.post("/spam/{pid}/delete")
def spam_delete(pid: int, db: Session = Depends(get_db)):
    p = db.get(SpamPattern, pid)
    if p:
        db.delete(p)
        db.commit()
    return RedirectResponse("/settings/spam", status_code=303)


@router.post("/spam/test", response_class=HTMLResponse)
def spam_test(domain: str = Form(""), db: Session = Depends(get_db)):
    n = normalize(domain)
    pats = []
    for p in db.scalars(select(SpamPattern).where(SpamPattern.active)).all():
        pt = Pattern(p.id, p.pattern, p.kind, p.category)
        if p.kind == "regex":
            try:
                pt.rx = re.compile(p.pattern, re.IGNORECASE)
            except re.error:
                continue
        pats.append(pt)
    hits = spam_hits(pats, n.name, n.unicode_name, n.suffix)
    if not domain.strip():
        return HTMLResponse("")
    if not hits:
        return HTMLResponse(f'<p class="msg ok">{n.name}: жоден патерн не спрацював</p>')
    items = "".join(f"<li>{h.category}: <code>{h.pattern}</code></li>" for h in hits)
    return HTMLResponse(f'<div class="msg err">{n.name}: спрацювали<ul>{items}</ul></div>')
