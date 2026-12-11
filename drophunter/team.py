"""Команда: хто що бачить.

Кожен користувач бачить домени зі «своїх» сайтів-джерел (тих, вигрузки яких він завантажував) і має
власні статуси («В роботі», «Куплено»…). Перевірки DNS / реєстрів спільні: однаковий домен у двох людей
перевіряється один раз. Адміністратор може ввімкнути режим «Уся команда» — бачити все.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Me:
    id: int
    username: str
    role: str = "member"
    display: str | None = None
    team: bool = False          # адміністратор дивиться на всю команду

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def name(self) -> str:
        return self.display or self.username


def _p(pg: bool) -> str:
    return "%(uid)s" if pg else ":uid"


def vis(me: Me | None, alias: str = "d", pg: bool = False) -> str:
    """Умова «домен видно цьому користувачу» (є посилання з його джерела)."""
    if me is None or me.team:
        return "TRUE"
    return (f"EXISTS (SELECT 1 FROM links l_ JOIN user_sources us_ ON us_.source_id = l_.source_id "
            f"WHERE l_.domain_id = {alias}.id AND us_.user_id = {_p(pg)})")


def src_vis(me: Me | None, alias: str = "s", pg: bool = False) -> str:
    """Умова «джерело належить цьому користувачу»."""
    if me is None or me.team:
        return "TRUE"
    return f"EXISTS (SELECT 1 FROM user_sources us_ WHERE us_.source_id = {alias}.id AND us_.user_id = {_p(pg)})"


def ud_join(alias: str = "d", pg: bool = False) -> str:
    """Підключає особистий статус поточного користувача як ud.status / ud.note / ud.status_at."""
    return f"LEFT JOIN user_domains ud ON ud.domain_id = {alias}.id AND ud.user_id = {_p(pg)}"


TEAM_STATUS = """(SELECT string_agg(coalesce(u_.display_name, u_.username) || ': ' || CASE x_.status WHEN 'bought' THEN 'купив' ELSE 'в роботі' END,
                                    ', ' ORDER BY x_.status_at)
                   FROM user_domains x_ JOIN users u_ ON u_.id = x_.user_id
                  WHERE x_.domain_id = d.id AND x_.user_id <> :uid AND x_.status IN ('working', 'bought'))"""


def params(me: Me | None) -> dict:
    return {"uid": me.id if me else 0}
