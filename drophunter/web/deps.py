from fastapi import Request

from drophunter.auth import current_username


class LoginRequired(Exception):
    pass


def require_login(request: Request) -> str:
    user = current_username(request)
    if not user:
        raise LoginRequired()
    return user
