"""Мінімальна автентифікація: користувачі в БД, пароль — scrypt, сесія в підписаному кукі."""
import base64
import hashlib
import hmac
import os

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from drophunter.models import User

_N, _R, _P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, dk_b64 = stored.split("$")
        dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=_N, r=_R, p=_P)
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except (ValueError, TypeError):
        return False


def authenticate(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.username == username))
    if user and verify_password(password, user.password_hash):
        return user
    return None


def ensure_admin(db: Session, username: str, password: str) -> str:
    """Створює адміна, якщо користувачів ще немає. Повертає опис дії."""
    if db.scalar(select(User).limit(1)) is not None:
        return "користувачі вже існують — пропускаю"
    if not password:
        return "ADMIN_PASSWORD не задано — адміна не створено"
    db.add(User(username=username, password_hash=hash_password(password), role="admin"))
    db.commit()
    return f"створено адміна «{username}»"


def set_password(db: Session, username: str, password: str) -> str:
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        db.add(User(username=username, password_hash=hash_password(password), role="admin"))
        db.commit()
        return f"створено адміністратора «{username}»"
    user.password_hash = hash_password(password)
    db.commit()
    return f"пароль «{username}» змінено"


def current_username(request: Request) -> str | None:
    return request.session.get("user")
