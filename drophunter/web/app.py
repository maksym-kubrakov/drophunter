"""FastAPI-застосунок: збирає роутери, сесії, статику, логін."""
import logging
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from drophunter import config, tasks
from drophunter.auth import authenticate
from drophunter.db import get_db
from drophunter.web import dashboard, domains, results, runs, settings, sources, team, uploads, watchlist
from drophunter.web.deps import LoginRequired
from drophunter.web.templating import templates

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with tasks.app.open():  # щоб веб міг ставити задачі в чергу
        yield


app = FastAPI(title="DropHunter", lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=config.SECRET_KEY, same_site="lax",
                   https_only=config.SECURE_COOKIES, max_age=60 * 60 * 24 * 30)
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")


@app.exception_handler(LoginRequired)
async def _login_required(request: Request, exc: LoginRequired):
    if request.headers.get("HX-Request"):
        return Response(status_code=200, headers={"HX-Redirect": "/login"})
    return RedirectResponse("/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...),
          db: Session = Depends(get_db)):
    user = authenticate(db, username.strip(), password)
    if not user or not user.active:
        return templates.TemplateResponse(request, "login.html", {"error": "Невірний логін або пароль"},
                                          status_code=401)
    request.session.clear()
    request.session["user"] = user.username
    request.session["uid"] = user.id
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/healthz")
def healthz():
    return {"ok": True}


app.include_router(dashboard.router)
app.include_router(uploads.router)
app.include_router(sources.router)
app.include_router(domains.router)
app.include_router(runs.router)
app.include_router(settings.router)
app.include_router(watchlist.router)
app.include_router(results.router)
app.include_router(team.router)
