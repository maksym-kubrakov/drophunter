from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from drophunter.db import get_db
from drophunter.models import User
from drophunter.team import Me


class LoginRequired(Exception):
    pass


def require_login(request: Request, db: Session = Depends(get_db)) -> Me:
    uid, username = request.session.get("uid"), request.session.get("user")
    user = None
    if uid:
        user = db.get(User, uid)
    elif username:
        user = db.scalar(select(User).where(User.username == username))
    if user is None or not user.active:
        request.session.clear()
        raise LoginRequired()
    me = Me(user.id, user.username, user.role, user.display_name,
            team=user.role == "admin" and bool(request.session.get("team")))
    request.state.me = me
    return me


def require_admin(me: Me = Depends(require_login)) -> Me:
    if not me.is_admin:
        raise HTTPException(403, "Ця сторінка — лише для адміністратора")
    return me
