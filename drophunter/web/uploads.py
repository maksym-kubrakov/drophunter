import hashlib
import logging
import re

from fastapi import APIRouter, Depends, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from drophunter import config, tasks
from drophunter.db import get_db
from drophunter.importer.csvparse import parse_filename
from drophunter.importer.normalize import OK, normalize
from drophunter.models import Source, Upload
from drophunter.web.deps import require_login
from drophunter.web.templating import templates

log = logging.getLogger("drophunter.web.uploads")
router = APIRouter(prefix="/uploads", dependencies=[Depends(require_login)])

# ccTLD, які масово використовують як «generic» — з них гео не вгадуємо
_GENERIC_CC = {"co", "io", "me", "tv", "ai", "cc", "fm", "gg", "ly", "to", "ws", "la", "sh", "ac", "eu", "su", "vc"}
_CC_TO_GEO = {"uk": "GB"}


def guess_geo(source_domain: str | None) -> str | None:
    if not source_domain:
        return None
    tld = source_domain.rsplit(".", 1)[-1].lower()
    if len(tld) == 2 and tld not in _GENERIC_CC:
        return _CC_TO_GEO.get(tld, tld.upper())
    return None


def _clean_geo(value: str | None) -> str | None:
    v = (value or "").strip().upper()
    return v[:16] if re.fullmatch(r"[A-Z0-9_-]{1,16}", v) else None


def _table_ctx(db: Session) -> dict:
    rows = db.scalars(select(Upload).order_by(Upload.id.desc()).limit(500)).all()
    busy = any(u.status in ("analyzing", "importing") for u in rows)
    ready = sum(1 for u in rows if u.status == "ready")
    return {"uploads": rows, "busy": busy, "ready_count": ready}


@router.get("", response_class=HTMLResponse)
def uploads_page(request: Request, db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "uploads.html", {**_table_ctx(db), "nav": "uploads"})


@router.get("/table", response_class=HTMLResponse)
def uploads_table(request: Request, db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db))


@router.post("", response_class=HTMLResponse)
async def upload_files(request: Request, files: list[UploadFile], db: Session = Depends(get_db)):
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
        if existing:
            messages.append(("warn", f"{f.filename}: цей файл уже завантажено раніше (№{existing.id}) — пропущено"))
            continue
        info = parse_filename(f.filename)
        source = info.source_domain
        if source:
            n = normalize(source)
            source = n.name if n.status == OK else source
        known = db.scalar(select(Source).where(Source.domain == source)) if source else None
        geo = (known.geo if known and known.geo else None) or guess_geo(source)
        stored = config.UPLOAD_DIR / f"{sha}.csv"
        stored.write_bytes(data)
        up = Upload(filename=f.filename, stored_path=str(stored), file_sha256=sha, size_bytes=len(data),
                    source_domain=source, geo=geo, export_at=info.export_at,
                    export_mode=info.mode, status="analyzing")
        db.add(up)
        db.commit()
        to_analyze.append(up.id)
        note = "" if source else " — не вдалося визначити джерело з імені файлу, вкажіть вручну"
        messages.append(("ok" if source else "warn", f"{f.filename}: прийнято{note}"))
    for uid in to_analyze:
        tasks.analyze_upload.defer(upload_id=uid)
    resp = templates.TemplateResponse(request, "partials/messages.html", {"messages": messages})
    resp.headers["HX-Trigger"] = "uploads-changed"
    return resp


def _get(db: Session, upload_id: int) -> Upload:
    up = db.get(Upload, upload_id)
    if up is None:
        raise HTTPException(404, "Завантаження не знайдено")
    return up


def _start_import(db: Session, up: Upload) -> bool:
    if up.status != "ready" or not up.source_domain:
        return False
    up.status = "importing"
    db.commit()
    tasks.import_upload.defer(upload_id=up.id)
    return True


@router.get("/{upload_id}", response_class=HTMLResponse)
def upload_detail(request: Request, upload_id: int, db: Session = Depends(get_db)):
    up = _get(db, upload_id)
    return templates.TemplateResponse(request, "upload_detail.html", {"u": up, "s": up.stats or {}, "nav": "uploads"})


@router.post("/{upload_id}/meta")
def upload_meta(upload_id: int, source_domain: str = Form(""), geo: str = Form(""),
                db: Session = Depends(get_db)):
    up = _get(db, upload_id)
    if up.status == "imported":
        raise HTTPException(400, "Файл уже імпортовано — джерело змінюйте на сторінці «Джерела»")
    n = normalize(source_domain)
    up.source_domain = n.name if n.status == OK else None
    up.geo = _clean_geo(geo)
    db.commit()
    return RedirectResponse(f"/uploads/{upload_id}", status_code=303)


@router.post("/{upload_id}/import")
def upload_import(request: Request, upload_id: int, db: Session = Depends(get_db)):
    up = _get(db, upload_id)
    _start_import(db, up)
    if request.headers.get("HX-Request"):
        return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db))
    return RedirectResponse(f"/uploads/{upload_id}", status_code=303)


@router.post("/import-ready", response_class=HTMLResponse)
def import_ready(request: Request, db: Session = Depends(get_db)):
    for up in db.scalars(select(Upload).where(Upload.status == "ready")).all():
        _start_import(db, up)
    return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db))


@router.post("/{upload_id}/delete", response_class=HTMLResponse)
def upload_delete(request: Request, upload_id: int, db: Session = Depends(get_db)):
    up = _get(db, upload_id)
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
        return templates.TemplateResponse(request, "partials/uploads_table.html", _table_ctx(db))
    return RedirectResponse("/uploads", status_code=303)


@router.post("/{upload_id}/reanalyze")
def upload_reanalyze(upload_id: int, db: Session = Depends(get_db)):
    up = _get(db, upload_id)
    if up.status in ("ready", "failed"):
        up.status = "analyzing"
        db.commit()
        tasks.analyze_upload.defer(upload_id=up.id)
    return RedirectResponse(f"/uploads/{upload_id}", status_code=303)
