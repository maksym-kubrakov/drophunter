import hashlib
import logging
import re

from fastapi import APIRouter, Depends, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from drophunter import config, tasks
from drophunter.db import get_db
from drophunter.importer.csvparse import parse_filename
from drophunter.importer.normalize import OK, normalize
from drophunter.models import Source, Upload
from drophunter.team import Me
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

log = logging.getLogger("drophunter.web.uploads")
router = APIRouter(prefix="/uploads", dependencies=[Depends(require_login)])

from drophunter.geo import GEO_LIST, GEO_NAMES, clean as _clean_geo, from_zone as guess_geo  # noqa: E402,F401


def _table_ctx(db: Session, me: Me) -> dict:
    q = select(Upload).order_by(Upload.id.desc()).limit(500)
    if not me.team:
        q = q.where(Upload.user_id == me.id)
    rows = db.scalars(q).all()
    busy = any(u.status in ("analyzing", "importing") for u in rows)
    ready = sum(1 for u in rows if u.status == "ready")
    ready = sum(1 for u in rows if u.status == "ready" and u.geo and u.source_domain)
    no_geo = sum(1 for u in rows if u.status in ("ready", "analyzing") and not u.geo)
    return {"uploads": rows, "busy": busy, "ready_count": ready, "no_geo": no_geo, "GEO_LIST": GEO_LIST}


@router.get("", response_class=HTMLResponse)
def uploads_page(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "uploads.html", {**_table_ctx(db, me), "GEO_NAMES": GEO_NAMES,
                                                                "nav": "uploads"})


@router.get("/table", response_class=HTMLResponse)
def uploads_table(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db, me))


@router.post("", response_class=HTMLResponse)
async def upload_files(request: Request, files: list[UploadFile], geo: str = Form(""), geo_other: str = Form(""),
                       me: Me = Depends(require_login), db: Session = Depends(get_db)):
    batch_geo = _clean_geo(geo_other if geo == "__other" else geo)   # ГЕО, вибране у формі для всіх файлів пачки (має пріоритет над вгадуванням)
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    messages: list[tuple[str, str]] = []  # (клас, текст)
    to_analyze: list[int] = []
    for f in files:
        if not f.filename:
            continue
        data = await f.read()
        if not data:
            messages.append(("err", f"{f.filename}: порожній файл"))
            continue
        sha = hashlib.sha256(data).hexdigest()
        existing = db.scalar(select(Upload).where(Upload.file_sha256 == sha))
        if existing and existing.user_id == me.id:
            messages.append(("warn", f"{f.filename}: цей файл ви вже завантажували (№{existing.id}) — пропущено"))
            continue
        if existing:   # той самий файл уже імпортував колега — просто додаємо сайт-джерело до «своїх»
            if existing.source_id:
                db.execute(text("""INSERT INTO user_sources (user_id, source_id) VALUES (:u, :s)
                                   ON CONFLICT DO NOTHING"""), {"u": me.id, "s": existing.source_id})
                db.commit()
                messages.append(("ok", f"{f.filename}: цей файл уже імпортував колега — сайт {existing.source_domain} "
                                       "додано до ваших, повторно нічого перевіряти не треба"))
            else:
                messages.append(("warn", f"{f.filename}: цей файл щойно завантажив колега й ще не імпортував — "
                                         "спробуйте пізніше"))
            continue
        info = parse_filename(f.filename)
        source = info.source_domain
        if source:
            n = normalize(source)
            source = n.name if n.status == OK else source
        known = db.scalar(select(Source).where(Source.domain == source)) if source else None
        zone_geo = guess_geo(source)
        geo = zone_geo or batch_geo or (known.geo if known and known.geo else None)
        stored = config.UPLOAD_DIR / f"{sha}.csv"
        stored.write_bytes(data)
        up = Upload(filename=f.filename, stored_path=str(stored), file_sha256=sha, size_bytes=len(data),
                    source_domain=source, geo=geo, export_at=info.export_at,
                    export_mode=info.mode, status="analyzing", user_id=me.id)
        db.add(up)
        db.commit()
        to_analyze.append(up.id)
        note = "" if source else " — не вдалося визначити джерело з імені файлу, вкажіть вручну"
        if zone_geo and batch_geo and zone_geo != batch_geo:
            note += f" — ГЕО {zone_geo} за зоною сайту (у пачці вказано {batch_geo})"
        if not geo:
            note += " — вкажіть ГЕО в таблиці нижче (без нього імпорт не почнеться)"
        messages.append(("ok" if source and geo else "warn", f"{f.filename}: прийнято{note}"))
    for uid in to_analyze:
        tasks.analyze_upload.defer(upload_id=uid)
    resp = templates.TemplateResponse(request, "partials/messages.html", {"messages": messages})
    resp.headers["HX-Trigger"] = "uploads-changed"
    return resp


def _get(db: Session, upload_id: int, me: Me) -> Upload:
    up = db.get(Upload, upload_id)
    if up is None or (up.user_id != me.id and not me.is_admin):
        raise HTTPException(404, "Завантаження не знайдено")
    return up


def _start_import(db: Session, up: Upload) -> bool:
    if up.status != "ready" or not up.source_domain or not up.geo:
        return False
    up.status = "importing"
    db.commit()
    tasks.import_upload.defer(upload_id=up.id)
    return True


@router.get("/{upload_id}", response_class=HTMLResponse)
def upload_detail(request: Request, upload_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    up = _get(db, upload_id, me)
    return templates.TemplateResponse(request, "upload_detail.html", {"u": up, "s": up.stats or {}, "nav": "uploads"})


@router.post("/{upload_id}/meta")
def upload_meta(upload_id: int, source_domain: str = Form(""), geo: str = Form(""),
                me: Me = Depends(require_login), db: Session = Depends(get_db)):
    up = _get(db, upload_id, me)
    if up.status == "imported":
        raise HTTPException(400, "Файл уже імпортовано — джерело змінюйте на сторінці «Джерела»")
    n = normalize(source_domain)
    up.source_domain = n.name if n.status == OK else None
    up.geo = _clean_geo(geo)
    db.commit()
    return RedirectResponse(f"/uploads/{upload_id}", status_code=303)


@router.post("/{upload_id}/geo", response_class=HTMLResponse)
def upload_geo(request: Request, upload_id: int, geo: str = Form(""), me: Me = Depends(require_login), db: Session = Depends(get_db)):
    """Змінити ГЕО прямо в таблиці (до імпорту)."""
    up = _get(db, upload_id, me)
    if up.status != "imported":
        up.geo = _clean_geo(geo)
        db.commit()
    return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db, me))


@router.post("/{upload_id}/import")
def upload_import(request: Request, upload_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    up = _get(db, upload_id, me)
    _start_import(db, up)
    if request.headers.get("HX-Request"):
        return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db, me))
    return RedirectResponse(f"/uploads/{upload_id}", status_code=303)


@router.post("/import-ready", response_class=HTMLResponse)
def import_ready(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    q = select(Upload).where(Upload.status == "ready")
    if not me.team:
        q = q.where(Upload.user_id == me.id)
    for up in db.scalars(q).all():
        _start_import(db, up)
    return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db, me))


@router.post("/{upload_id}/delete", response_class=HTMLResponse)
def upload_delete(request: Request, upload_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    up = _get(db, upload_id, me)
    if up.status in ("imported", "importing"):
        raise HTTPException(400, "Імпортований файл видалити не можна")
    try:
        from pathlib import Path
        Path(up.stored_path).unlink(missing_ok=True)
    except OSError:
        log.warning("cannot delete %s", up.stored_path)
    db.delete(up)
    db.commit()
    if request.headers.get("HX-Request"):
        return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db, me))
    return RedirectResponse("/uploads", status_code=303)


@router.post("/{upload_id}/reanalyze")
def upload_reanalyze(upload_id: int, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    up = _get(db, upload_id, me)
    if up.status in ("ready", "failed"):
        up.status = "analyzing"
        db.commit()
        tasks.analyze_upload.defer(upload_id=up.id)
    return RedirectResponse(f"/uploads/{upload_id}", status_code=303)
