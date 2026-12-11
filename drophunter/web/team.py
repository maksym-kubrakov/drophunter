"""Команда: користувачі (лише адміністратор), власний пароль, перемикач «Мої сайти / Уся команда»."""
import re

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from drophunter.auth import hash_password, verify_password
from drophunter.db import get_db
from drophunter.models import User
from drophunter.team import Me
from drophunter.web.deps import require_admin, require_login
from drophunter.web.templating import templates

router = APIRouter()
ROLES = {"member": "Учасник", "admin": "Адміністратор"}
MIN_PASSWORD = 8


def _users(db: Session):
    return db.execute(text("""
        SELECT u.id, u.username, u.display_name, u.role, u.active, u.created_at, u.last_login_at,
               (SELECT count(*) FROM user_sources us WHERE us.user_id = u.id) AS sources,
               (SELECT count(*) FROM uploads up WHERE up.user_id = u.id) AS uploads,
               (SELECT count(*) FROM user_domains ud WHERE ud.user_id = u.id AND ud.status = 'bought') AS bought
        FROM users u ORDER BY u.active DESC, u.role, u.username""")).mappings().all()


def _page(request: Request, db: Session, msg: tuple[str, str] | None = None, status: int = 200):
    return templates.TemplateResponse(request, "team.html", {"users": _users(db), "ROLES": ROLES, "msg": msg,
                                                             "MIN_PASSWORD": MIN_PASSWORD, "nav": "team"},
                                      status_code=status)


@router.get("/team", response_class=HTMLResponse)
def team_page(request: Request, me: Me = Depends(require_admin), db: Session = Depends(get_db)):
    return _page(request, db)


@router.post("/team/add", response_class=HTMLResponse)
def team_add(request: Request, username: str = Form(...), password: str = Form(...), display_name: str = Form(""),
             role: str = Form("member"), me: Me = Depends(require_admin), db: Session = Depends(get_db)):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{2,64}", username):
        return _page(request, db, ("err", "Логін: 2–64 символи, латиниця, цифри, крапка, дефіс, підкреслення."), 400)
    if len(password) < MIN_PASSWORD:
        return _page(request, db, ("err", f"Пароль має бути щонайменше {MIN_PASSWORD} символів."), 400)
    if db.scalar(select(User).where(User.username == username)):
        return _page(request, db, ("err", f"Користувач «{username}» уже існує."), 400)
    db.add(User(username=username, password_hash=hash_password(password), role=role if role in ROLES else "member",
                display_name=display_name.strip()[:64] or None))
    db.commit()
    return _page(request, db, ("ok", f"Додано «{username}». Передайте логін і пароль колезі особисто — "
                                     "він зможе змінити пароль у «Мій акаунт»."))


@router.post("/team/{user_id:int}", response_class=HTMLResponse)
def team_update(request: Request, user_id: int, action: str = Form(...), password: str = Form(""),
                role: str = Form(""), me: Me = Depends(require_admin), db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(404)
    if u.id == me.id and action in ("deactivate", "role"):
        return _page(request, db, ("err", "Не можна вимкнути себе чи зняти з себе права адміністратора."), 400)
    if action == "password":
        if len(password) < MIN_PASSWORD:
            return _page(request, db, ("err", f"Пароль має бути щонайменше {MIN_PASSWORD} символів."), 400)
        u.password_hash = hash_password(password)
        msg = f"Пароль «{u.username}» змінено."
    elif action == "deactivate":
        u.active = False
        msg = f"«{u.username}» вимкнено — увійти не зможе. Дані збережено."
    elif action == "activate":
        u.active = True
        msg = f"«{u.username}» знову активний."
    elif action == "role" and role in ROLES:
        u.role = role
        msg = f"«{u.username}» тепер: {ROLES[role]}."
    else:
        raise HTTPException(400)
    db.commit()
    return _page(request, db, ("ok", msg))


@router.post("/team/view")
def team_view(request: Request, all: str = Form(""), back: str = Form("/"), me: Me = Depends(require_admin)):
    """Перемикач адміністратора: «Мої сайти» ↔ «Уся команда»."""
    request.session["team"] = all == "on"
    return RedirectResponse(back if back.startswith("/") and not back.startswith("//") else "/", status_code=303)


@router.get("/account", response_class=HTMLResponse)
def account_page(request: Request, me: Me = Depends(require_login), db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "account.html", {"msg": None, "MIN_PASSWORD": MIN_PASSWORD,
                                                                "u": db.get(User, me.id), "nav": "account"})


@router.post("/account", response_class=HTMLResponse)
def account_save(request: Request, current: str = Form(""), new: str = Form(""), display_name: str = Form(""),
                 me: Me = Depends(require_login), db: Session = Depends(get_db)):
    u = db.get(User, me.id)
    msg = ("ok", "Збережено.")
    u.display_name = display_name.strip()[:64] or None
    if new:
        if not verify_password(current, u.password_hash):
            msg = ("err", "Поточний пароль невірний — новий не збережено.")
        elif len(new) < MIN_PASSWORD:
            msg = ("err", f"Новий пароль має бути щонайменше {MIN_PASSWORD} символів.")
        else:
            u.password_hash = hash_password(new)
            msg = ("ok", "Пароль змінено.")
    db.commit()
    return templates.TemplateResponse(request, "account.html", {"msg": msg, "MIN_PASSWORD": MIN_PASSWORD, "u": u,
                                                                "nav": "account"},
                                      status_code=200 if msg[0] == "ok" else 400)
