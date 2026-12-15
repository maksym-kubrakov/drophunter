"""Інтеграційний тест воронки (DNS на фейковому резолвері → кандидати → префільтр).
Потрібна тестова БД (TEST_DATABASE_URL), інакше пропускається."""
import asyncio
import json
import os
import threading
from datetime import datetime, timedelta, timezone

import pytest

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL не задано")

HEADER = '"Domain"\t"DR"\t"Dofollow ref. domains"\t"Dofollow linked domains"\t"Traffic"\t"Linked pages"\t"Links from target"\t"Dofollow"\t"First seen"\n'


def csv_text(rows):
    return HEADER + "".join(f'"{d}"\t"{dr}"\t"1"\t"1"\t"0"\t"1"\t"1"\t"1"\t"2020-01-01 00:00:00"\n' for d, dr in rows)


@pytest.fixture(scope="module")
def fake_dns():
    from tests import fakedns
    loop = asyncio.new_event_loop()
    started = threading.Event()

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(fakedns.serve("127.0.0.1", 5391))
        started.set()
        loop.run_forever()
    threading.Thread(target=run, daemon=True).start()
    started.wait(5)
    yield ("127.0.0.1", 5391)
    loop.call_soon_threadsafe(loop.stop)


@pytest.fixture(scope="module")
def world(tmp_path_factory, fake_dns):
    import subprocess
    import sys
    from pathlib import Path

    import psycopg

    from drophunter import config
    config.DATA_DIR = Path(tmp_path_factory.mktemp("data"))
    config.UPLOAD_DIR = config.DATA_DIR / "uploads"
    config.DNS_RESOLVER, config.DNS_PORT = fake_dns
    with psycopg.connect(config.PG_CONNINFO, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True,
                   env={**os.environ, "DATABASE_URL": os.environ["TEST_DATABASE_URL"]})
    subprocess.run([sys.executable, "-m", "procrastinate", "--app=drophunter.tasks.app", "schema", "--apply"],
                   check=True, capture_output=True,
                   env={**os.environ, "DATABASE_URL": os.environ["TEST_DATABASE_URL"]})
    from drophunter.cli import import_path
    d = tmp_path_factory.mktemp("csv")
    common = [("polskatimesi.pl", 0), ("multi-src.pl", 2)]
    files = {
        "a.pl": common + [("example-drop.pl", 20), ("lowdr-drop.pl", 3), ("satriahoki88.com", 30),
                          ("slotsguide.pl", 25), ("dropped.de", 40), ("alive-site.pl", 50),
                          ("servfail-drop.pl", 30), ("nons-drop.pl", 30), ("x.tk", 15)],
        "b.pl": common,
        "c.pl": [("polskatimesi.pl", 0)],
        "d.pl": [("multi-src.pl", 2)],
    }
    for src, rows in files.items():
        p = d / f"{src}-linked-domains-subdomains_2026-11-26_16-14-57.csv"
        p.write_text(csv_text(rows), encoding="utf-16")
        import_path(p)
    from drophunter.db import pg_connect
    conn = pg_connect()
    conn.autocommit = True
    gid = conn.execute("INSERT INTO source_groups (name) VALUES ('Polska Press') RETURNING id").fetchone()[0]
    conn.execute("UPDATE sources SET group_id=%s WHERE domain IN ('a.pl','b.pl','c.pl')", (gid,))
    yield conn
    conn.close()


class FakeRegistryNet:
    """Фейкові реєстри для етапу доступності: без жодного запиту в інтернет."""
    NASK = "https://rdap.dns.pl/domain/"
    REPLIES = {
        NASK + "example-drop.pl": (404, '{"errorCode":404}', {}),                      # вільний
        # зареєстрований, без DNS, термін спливає за 10 днів → «скоро звільниться»
        NASK + "slotsguide.pl": (200, '{"events":[{"eventAction":"expiration","eventDate":"%s"}]}' % (
            (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")), {}),
        NASK + "multi-src.pl": (429, "", {"retry-after": "3600"}),                     # ліміт → відкласти
    }
    calls: list = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    DYNADOT: dict = {}      # домен → запис bulk_search (якщо тест вмикає Dynadot)

    async def get(self, url, headers=None):
        from urllib.parse import parse_qs, urlparse

        from drophunter.availability.net import HttpReply
        FakeRegistryNet.calls.append(url)
        if url.startswith("https://api.dynadot.com/"):
            assert headers and headers["Authorization"].startswith("Bearer ")
            names = parse_qs(urlparse(url).query)["domain_name_list"][0].split(",")
            assert len(names) <= 5
            items = [{"domain_name": n, **self.DYNADOT.get(n, {"available": "no", "source": "registry"})}
                     for n in names]
            return HttpReply(200, json.dumps({"code": 200, "data": {"domain_result_list": items}}), {})
        code, text, headers = self.REPLIES.get(url, (500, "no fixture", {}))
        return HttpReply(code, text, headers)

    async def whois(self, server, query):
        if server == "whois.dns.pl":   # підтвердження «вільного» .pl — шаблон реальної відповіді NASK
            return (f"No information available about domain name {query} in the Registry NASK database.\n\n"
                    "WHOIS database responses:       https://dns.pl/en/whois\n")
        raise ConnectionError("whois у тестах вимкнено")


@pytest.fixture(autouse=True)
def fake_registries(monkeypatch):
    from drophunter import skiplist
    from drophunter.availability import runner
    monkeypatch.setattr(runner, "NET_FACTORY", FakeRegistryNet)

    def no_internet(url):
        raise ConnectionError("Tranco у тестах вимкнено")
    monkeypatch.setattr(skiplist, "HTTP_GET", no_internet)
    from drophunter.pipeline import run as run_mod
    monkeypatch.setattr(run_mod, "AVAIL_WAIT_MINUTES", 0)   # у тестах не чекаємо кінця паузи реєстру
    FakeRegistryNet.calls = []


def new_run(conn, **params):
    from psycopg.types.json import Jsonb
    return conn.execute("INSERT INTO runs (kind, status, params, stats) VALUES ('pipeline','queued',%s,'{}') RETURNING id",
                        (Jsonb(params),)).fetchone()[0]


def states(conn):
    return {n: (dns, cand, pf, reasons) for n, dns, cand, pf, reasons in conn.execute(
        "SELECT name, dns_state, dns_candidate, prefilter_state, prefilter_reasons FROM domains WHERE norm_status='OK'")}


def test_full_run(world, monkeypatch):
    from drophunter.pipeline import dnscheck, run
    from drophunter.pipeline.run import run_pipeline
    monkeypatch.setattr(run, "BATCH", 3)   # кілька пачок = кілька event loop'ів
    orig = run.make_checker
    monkeypatch.setattr(run, "make_checker", lambda s: (lambda c: (setattr(c, "concurrency", 2), c)[1])(orig(s)))
    rid = new_run(world)
    run_pipeline(rid)
    status, error, stats = world.execute("SELECT status, error, stats FROM runs WHERE id=%s", (rid,)).fetchone()
    assert status == "done", error
    st = states(world)
    assert st["example-drop.pl"][:3] == ("NXDOMAIN", True, "PASS")
    assert st["slotsguide.pl"][2] == "PASS"          # просто «slot» не спам
    assert st["alive-site.pl"][:3] == ("ALIVE", False, None)
    assert st["servfail-drop.pl"][:3] == ("SERVFAIL", False, None)   # зареєстрований
    assert st["nons-drop.pl"][:3] == ("NO_NS", False, None)
    assert st["lowdr-drop.pl"][2] == "FAIL" and st["lowdr-drop.pl"][3][0].startswith("low_dr|")
    assert st["satriahoki88.com"][2] == "FAIL" and any(r.startswith("spam|") for r in st["satriahoki88.com"][3])
    assert st["dropped.de"][2] == "BIN"
    reasons = st["polskatimesi.pl"][3]
    assert st["polskatimesi.pl"][2] == "FAIL" and any(r.startswith("template|") for r in reasons)
    # 3 джерела, але a,b — одна мережа, d — окрема → 2 мережі → проходить попри DR 2
    assert st["multi-src.pl"][2] == "PASS"
    # .tk — wildcard-зона у фейковому DNS: домен ALIVE, але DNS неінформативний → кандидат (а далі кошик за зоною)
    assert st["x.tk"][1] is True and st["x.tk"][2] == "BIN"
    assert "tk" in stats["stages"]["dns"]["wildcard_zones"]
    funnel = {f["key"]: f["n"] for f in stats["funnel"]}
    assert funnel["passed"] == 3   # example-drop, slotsguide, multi-src
    # --- доступність (M3) ---
    av = {n: (s, d) for n, s, d in world.execute(
        "SELECT name, avail_status, avail_detail FROM domains WHERE prefilter_state='PASS'")}
    assert av["example-drop.pl"][0] == "AVAILABLE"
    assert av["slotsguide.pl"][0] == "SOON_FREE"        # зареєстрований, але NXDOMAIN → watchlist
    assert av["multi-src.pl"][0] is None                # NASK на паузі → відкладено, не вгадано
    a = stats["stages"]["avail"]
    assert a["deferred"] == 1 and a["states"] == {"AVAILABLE": 1, "SOON_FREE": 1}
    assert funnel["available"] == 1 and funnel["soon_free"] == 1
    paused = world.execute("SELECT open_until > now() FROM service_state WHERE service='nask_rdap'").fetchone()
    assert paused == (True,)                            # пауза пережила б рестарт: вона в БД
    raw = world.execute("""SELECT count(*) FROM avail_checks c JOIN domains d ON d.id=c.domain_id
                           WHERE d.name='example-drop.pl'""").fetchone()[0]
    assert raw == 2                                     # RDAP 404 + підтвердження WHOIS NASK


def test_second_run_respects_ttl_and_logs_transitions(world):
    from tests import fakedns
    from drophunter.pipeline.run import run_pipeline
    rid = new_run(world)
    run_pipeline(rid)
    stats = world.execute("SELECT stats FROM runs WHERE id=%s", (rid,)).fetchone()[0]
    assert stats["stages"]["dns"]["total"] == 0           # усе свіже
    # домен «помер» → після force-прогону має бути подія ALIVE → NXDOMAIN
    fakedns.FIXED["alive-site.pl"] = "NXDOMAIN"
    rid = new_run(world, force_dns=True)
    run_pipeline(rid)
    ev = world.execute("""SELECT from_state, to_state FROM domain_events e JOIN domains d ON d.id=e.domain_id
                          WHERE d.name='alive-site.pl'""").fetchall()
    assert ev == [("ALIVE", "NXDOMAIN")]
    assert states(world)["alive-site.pl"][1] is True
    diff = world.execute("SELECT stats->'diff' FROM runs WHERE id=%s", (rid,)).fetchone()[0]
    assert diff["died"]["n"] == 1 and diff["died"]["items"][0]["name"] == "alive-site.pl"   # «що змінилось»


def test_paused_service_defers_on_next_run_and_recheck_task(world):
    from drophunter.availability import runner
    from drophunter.pipeline.run import run_pipeline
    # NASK ще на паузі (з попереднього тесту) → наступний прогін не робить жодного запиту до нього
    FakeRegistryNet.calls = []
    rid = new_run(world, only_avail=True)
    run_pipeline(rid)
    st = world.execute("SELECT status, stats FROM runs WHERE id=%s", (rid,)).fetchone()
    a = st[1]["stages"]["avail"]
    assert st[0] == "done" and a["deferred"] >= 1 and a["done"] == 0   # усі .pl відкладено, нічого не вгадано
    assert FakeRegistryNet.calls == []
    # зняли паузу вручну → «Перевірити ще раз зараз» для одного домену
    world.execute("UPDATE service_state SET open_until=NULL, failures=0 WHERE service='nask_rdap'")
    FakeRegistryNet.REPLIES[FakeRegistryNet.NASK + "multi-src.pl"] = (404, "{}", {})
    did = world.execute("SELECT id FROM domains WHERE name='multi-src.pl'").fetchone()[0]
    runner.check_ids(world, [did])
    assert world.execute("SELECT avail_status FROM domains WHERE id=%s", (did,)).fetchone()[0] == "AVAILABLE"


def test_nask_deleted_list_marks_matches(world, fixtures_dir):
    from drophunter.availability import nask_list
    stamp, names = nask_list.parse(fixtures_dir.joinpath("availability/nask_deleted_sample.txt").read_text())
    assert stamp.startswith("2026-12-11") and "1hnat.pl" in names and "2027jacekmuranski.com.pl" in names
    FakeRegistryNet.REPLIES[nask_list.URL] = (200, "2026-12-12 08:00:00 CET\n\nexample-drop.pl\nnot-ours.pl\n", {})
    res = nask_list.fetch_and_apply(world)
    assert res["count"] == 2 and res["matched"] == 1
    ev = world.execute("""SELECT to_state FROM domain_events e JOIN domains d ON d.id=e.domain_id
                          WHERE d.name='example-drop.pl' AND e.kind='nask_deleted'""").fetchall()
    assert ev == [("DELETED",)]
    # той самий список удруге — без дублів
    assert nask_list.fetch_and_apply(world)["matched_ids"] == []


def test_controls_fail_stops_run(world):
    from drophunter import config
    from drophunter.pipeline.run import run_pipeline
    old = config.DNS_PORT
    config.DNS_PORT = 5399   # там нікого немає → таймаути
    world.execute("""INSERT INTO settings (key, value) VALUES ('dns.timeout', '1'), ('dns.attempts', '1')""")
    try:
        rid = new_run(world)
        run_pipeline(rid)
    finally:
        config.DNS_PORT = old
        world.execute("DELETE FROM settings WHERE key IN ('dns.timeout', 'dns.attempts')")
    status, error = world.execute("SELECT status, error FROM runs WHERE id=%s", (rid,)).fetchone()
    assert status == "failed" and "Контрольні DNS-запити" in error


def test_stop_before_start_pauses(world):
    from drophunter.pipeline.run import run_pipeline
    rid = new_run(world)
    world.execute("UPDATE runs SET status='stopping' WHERE id=%s", (rid,))
    run_pipeline(rid)
    assert world.execute("SELECT status FROM runs WHERE id=%s", (rid,)).fetchone()[0] == "paused"


class FakeAhrefs:
    """Фейковий Ahrefs: відповідає на batch-analysis, рахує units як справжній (max(50, 25 × n))."""
    posts: list = []
    code = 200

    def __init__(self, key):
        self.key = key

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def post(self, url, body):
        from drophunter.ahrefs.client import Reply
        names = [t["url"] for t in body["targets"]]
        FakeAhrefs.posts.append(names)
        if FakeAhrefs.code != 200:
            return Reply(FakeAhrefs.code, '{"error":"invalid api key"}', {})
        data = {"example-drop.pl": {"domain_rating": 38, "refdomains": 220, "refdomains_dofollow": 180,
                                    "backlinks": 2000, "linked_domains": 30, "org_keywords": 12, "org_traffic": 40},
                "multi-src.pl": {"domain_rating": 41, "refdomains": 9, "refdomains_dofollow": 5,
                                 "backlinks": 50, "linked_domains": 4000, "org_keywords": 0, "org_traffic": 0}}
        targets = [{"url": n, **data.get(n, {"domain_rating": 0})} for n in names]
        units = str(max(50, 25 * len(names)))
        return Reply(200, __import__("json").dumps({"targets": targets}),
                     {"x-api-units-cost-total-actual": units, "x-api-units-cost-total": units, "x-api-cache": "miss"})


def _set(conn, key, value):
    import json
    conn.execute("""INSERT INTO settings (key, value) VALUES (%s, %s)
                    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value""", (key, json.dumps(value)))


def _decide(conn, rid, decision):
    import json
    conn.execute("UPDATE runs SET status='queued', params = params || %s::jsonb WHERE id=%s",
                 (json.dumps({"ahrefs": decision, "phase": "ahrefs"}), rid))


def test_ahrefs_without_key_is_skipped_and_scored(world, monkeypatch):
    from drophunter.pipeline.run import run_pipeline
    monkeypatch.delenv("AHREFS_API_KEY", raising=False)
    rid = new_run(world, phase="ahrefs")
    run_pipeline(rid)
    status, stats = world.execute("SELECT status, stats FROM runs WHERE id=%s", (rid,)).fetchone()
    assert status == "done" and stats["stages"]["ahrefs"]["status"] == "no_key"
    badges = world.execute("SELECT badges FROM domains WHERE name='example-drop.pl'").fetchone()[0]
    assert "little_data" in badges                     # скор є, але лише з CSV


def test_ahrefs_confirm_approve_and_budget(world, monkeypatch):
    from drophunter.ahrefs import client
    from drophunter.pipeline.run import run_pipeline
    monkeypatch.delenv("AHREFS_API_KEY", raising=False)
    monkeypatch.setattr(client, "HTTP_FACTORY", FakeAhrefs)
    FakeAhrefs.posts, FakeAhrefs.code = [], 200
    _set(world, "ahrefs.api_key", "test-key")
    try:
        # 1) прогін зупиняється й чекає рішення — жодного запиту до Ahrefs
        rid = new_run(world, phase="ahrefs")
        run_pipeline(rid)
        status, stats = world.execute("SELECT status, stats FROM runs WHERE id=%s", (rid,)).fetchone()
        plan = stats["stages"]["ahrefs"]["plan"]
        assert status == "confirm" and FakeAhrefs.posts == []
        assert plan["due"] == 2 and plan["fit"] == 2 and plan["forecast"] == 50
        # 2) підтвердили → метрики, витрати, скор, плашки
        _decide(world, rid, "approve")
        run_pipeline(rid)
        status, stats = world.execute("SELECT status, stats FROM runs WHERE id=%s", (rid,)).fetchone()
        assert status == "done", stats
        assert stats["stages"]["ahrefs"]["units"] == 50 and stats["stages"]["ahrefs"]["done"] == 2
        assert FakeAhrefs.posts == [["example-drop.pl", "multi-src.pl"]] or \
            FakeAhrefs.posts == [["multi-src.pl", "example-drop.pl"]]
        rows = {n: (dr, rd, sc, b) for n, dr, rd, sc, b in world.execute(
            "SELECT name, ah_dr, ah_refdomains_dofollow, score, badges FROM domains WHERE ah_fetched_at IS NOT NULL")}
        assert rows["example-drop.pl"][:2] == (38, 180) and "recommended" in rows["example-drop.pl"][3]
        assert "risky" in rows["multi-src.pl"][3]          # лінкофарм + накрутка DR
        assert world.execute("SELECT sum(units) FROM api_usage WHERE service='ahrefs'").fetchone()[0] == 50
        assert world.execute("SELECT count(*) FROM ahrefs_snapshots").fetchone()[0] == 2
        # 3) повторний прогін: кеш 30 днів → нічого не тягнемо
        rid = new_run(world, phase="ahrefs")
        run_pipeline(rid)
        st = world.execute("SELECT status, stats FROM runs WHERE id=%s", (rid,)).fetchone()
        assert st[0] == "done" and st[1]["stages"]["ahrefs"]["status"] == "nothing"
        # 4) бюджет місяця вичерпано → навіть не питаємо, а кажемо про бюджет
        world.execute("UPDATE domains SET ah_fetched_at = NULL")
        _set(world, "ahrefs.budget_month", 60)            # 50 уже витрачено, лишилось 10 < мінімуму 50
        rid = new_run(world, phase="ahrefs")
        run_pipeline(rid)
        _decide(world, rid, "approve")
        run_pipeline(rid)
        st = world.execute("SELECT status, stats FROM runs WHERE id=%s", (rid,)).fetchone()
        assert st[1]["stages"]["ahrefs"]["status"] == "budget" and len(FakeAhrefs.posts) == 1
        # 5) недійсний ключ → зрозуміла помилка, прогін завершується
        _set(world, "ahrefs.budget_month", 100000)
        FakeAhrefs.code = 401
        rid = new_run(world, phase="ahrefs")
        run_pipeline(rid)
        _decide(world, rid, "approve")
        run_pipeline(rid)
        st = world.execute("SELECT status, stats FROM runs WHERE id=%s", (rid,)).fetchone()
        assert st[0] == "done" and "доступі" in st[1]["stages"]["ahrefs"]["error"]
    finally:
        FakeAhrefs.code = 200
        world.execute("DELETE FROM settings WHERE key LIKE 'ahrefs.%'")



def test_schedule_tick_every_two_weeks_and_expires_confirm(world):
    from datetime import datetime, timedelta, timezone

    from drophunter import schedule
    from drophunter.pipeline.run import run_pipeline
    from drophunter.settings_store import DEFAULTS
    s = {**DEFAULTS, "schedule.enabled": True, "schedule.time": "03:00", "schedule.tz": "UTC"}
    day = datetime(2031, 5, 5, tzinfo=timezone.utc)           # майбутнє, щоб не перетнутись з іншими прогонами
    assert schedule.tick(world, {**s, "schedule.enabled": False}, day + timedelta(hours=5)) is None
    # перша автоперевірка — через 14 днів після першого завантаження (тут воно давно минуло → наздоганяємо)
    rid = schedule.tick(world, s, day + timedelta(hours=5))
    assert rid and schedule.tick(world, s, day + timedelta(hours=6)) is None    # не двічі за день
    run_pipeline(rid)
    st = world.execute("SELECT status, params, stats FROM runs WHERE id=%s", (rid,)).fetchone()
    assert st[0] == "done" and st[1]["scheduled"] and "diff" in st[2]
    assert st[1]["scope"]["kind"] == "all" and st[1]["force_avail"]          # автоперевірка — усі домени
    # прогін, що чекає рішення щодо Ahrefs понад 20 год, закривається без Ahrefs і не блокує наступний день
    world.execute("""UPDATE runs SET status='confirm', started_at=%s,
                     stats = jsonb_set(stats, '{stages,ahrefs}', '{"status":"confirm"}') WHERE id=%s""",
                  (day + timedelta(hours=5), rid))
    assert schedule.tick(world, s, day + timedelta(days=13, hours=5)) is None   # раз на 14 днів
    rid2 = schedule.tick(world, s, day + timedelta(days=14, hours=5))
    assert rid2 and rid2 != rid
    st = world.execute("SELECT status, stats->'stages'->'ahrefs'->>'status' FROM runs WHERE id=%s", (rid,)).fetchone()
    assert st == ("done", "expired")
    world.execute("UPDATE runs SET status='done' WHERE id=%s", (rid2,))


def _user(conn, name, role="member", sources=()):
    from drophunter.auth import hash_password
    uid = conn.execute("""INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)
                          ON CONFLICT (username) DO UPDATE SET role = EXCLUDED.role RETURNING id""",
                       (name, hash_password("test-pass-123"), role)).fetchone()[0]
    for src in sources:
        conn.execute("""INSERT INTO user_sources (user_id, source_id) SELECT %s, id FROM sources WHERE domain=%s
                        ON CONFLICT DO NOTHING""", (uid, src))
    return uid


def test_reminders(world):
    from drophunter import reminders
    from drophunter.db import SessionLocal
    from drophunter.team import Me
    uid = _user(world, "rem-user", sources=["a.pl"])
    did = world.execute("SELECT id FROM domains WHERE name='example-drop.pl'").fetchone()[0]
    world.execute("""INSERT INTO user_domains (user_id, domain_id, status, status_at)
                     VALUES (%s, %s, 'later', now() - interval '30 days')""", (uid, did))
    try:
        with SessionLocal() as db:
            rem = reminders.build(db, Me(uid, "rem-user"))
            other = reminders.build(db, Me(_user(world, "rem-other"), "rem-other"))
        texts = " | ".join(r["text"] for r in rem)
        assert "відкладених" in texts and "Розклад" not in texts   # прогони — лише за запитом, не нагадуємо
        assert [r["level"] for r in rem] == sorted([r["level"] for r in rem], key=reminders.ORDER.get)
        assert "відкладених" not in " | ".join(r["text"] for r in other)   # статуси — особисті
    finally:
        world.execute("DELETE FROM user_domains WHERE user_id=%s", (uid,))


# ---------- команда, вибірковий прогін, великі сайти ----------

def test_visibility_and_personal_statuses(world):
    from drophunter.db import SessionLocal
    from drophunter.team import Me, params, vis
    from drophunter.web.results import set_user_status
    alice = Me(_user(world, "alice", sources=["a.pl"]), "alice")
    bob = Me(_user(world, "bob", sources=["b.pl"]), "bob")
    admin_team = Me(_user(world, "boss", role="admin"), "boss", role="admin", team=True)
    seen = lambda me: {r[0] for r in world.execute(  # noqa: E731
        f"SELECT d.name FROM domains d WHERE {vis(me, pg=True)}", {"uid": me.id})}
    assert "example-drop.pl" in seen(alice) and "example-drop.pl" not in seen(bob)
    assert "multi-src.pl" in seen(bob) and "polskatimesi.pl" in seen(bob)
    assert seen(admin_team) >= seen(alice) | seen(bob)
    did = world.execute("SELECT id FROM domains WHERE name='example-drop.pl'").fetchone()[0]
    with SessionLocal() as db:
        set_user_status(db, bob, [did], "bought")             # не бачить — нічого не змінюється
        set_user_status(db, alice, [did], "bought", "для проєкту X")
        set_user_status(db, alice, [did], "bought")           # note=None → нотатку не стирає
    rows = world.execute("SELECT user_id, status, note FROM user_domains WHERE domain_id=%s", (did,)).fetchall()
    assert rows == [(alice.id, "bought", "для проєкту X")]
    ev = world.execute("SELECT user_id, to_state FROM domain_events WHERE domain_id=%s AND kind='user'",
                       (did,)).fetchall()
    assert ev == [(alice.id, "bought")]
    from drophunter.team import TEAM_STATUS
    from sqlalchemy import text
    with SessionLocal() as db:
        team = db.execute(text(f"SELECT {TEAM_STATUS} FROM domains d WHERE d.id=:i"),
                          {**params(admin_team), "i": did}).scalar()
    assert team == "alice: купив"
    world.execute("DELETE FROM user_domains WHERE domain_id=%s", (did,))


def test_scoped_run_checks_only_chosen_domains(world):
    from drophunter.pipeline.run import run_pipeline, scope_sql
    bob = _user(world, "bob", sources=["b.pl"])
    assert scope_sql({}) == ("TRUE", {})
    for scope, expect in (
        ({"kind": "all", "user": bob}, {"multi-src.pl"}),
        ({"kind": "names", "names": ["example-drop.pl"]}, {"example-drop.pl"}),
        ({"kind": "geo", "geo": ["XX"]}, set()),
    ):
        world.execute("UPDATE service_state SET open_until = NULL, failures = 0")
        FakeRegistryNet.calls = []
        rid = world.execute("""INSERT INTO runs (kind, status, params, stats) VALUES ('pipeline','queued', %s, '{}')
                               RETURNING id""", (psycopg_json({"only_avail": True, "force_avail": True,
                                                               "scope": scope}),)).fetchone()[0]
        run_pipeline(rid)
        status, funnel = world.execute("SELECT status, stats->'funnel' FROM runs WHERE id=%s", (rid,)).fetchone()
        assert status == "done", status
        checked = {u.rsplit("/", 1)[-1] for u in FakeRegistryNet.calls}
        assert checked == expect, (scope, checked)
        universe = {f["key"]: f["n"] for f in funnel}["universe"]
        total = world.execute("SELECT count(*) FROM domains").fetchone()[0]
        assert universe < total                                    # воронка — лише в межах вибору


def psycopg_json(v):
    from psycopg.types.json import Jsonb
    return Jsonb(v)


def test_skiplist_marks_and_restores(world):
    import io
    import zipfile

    from drophunter import skiplist
    assert skiplist.parse(["google.*", "x.com", "*.gov.pl", "# коментар", "bad rule!"]) == (
        ["x.com"], ["google"], ["gov.pl"], ["bad rule!"])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "1,google.com\n2,youtube.com\n3,alive-site.pl\n")
    assert skiplist.parse_tranco(buf.getvalue(), 2) == [("google.com", 1), ("youtube.com", 2)]

    world.execute("INSERT INTO popular_domains (name, rank) VALUES ('alive-site.pl', 3) ON CONFLICT DO NOTHING")
    s = {"skip.list": ["dropped.*", "nons-drop.pl"], "skip.tranco_top": 10}
    res = skiplist.apply(world, s)
    st = dict(world.execute("""SELECT name, norm_status FROM domains
                               WHERE name IN ('dropped.de','nons-drop.pl','alive-site.pl','example-drop.pl')""").fetchall())
    assert st == {"dropped.de": "SKIPPED", "nons-drop.pl": "SKIPPED", "alive-site.pl": "SKIPPED",
                  "example-drop.pl": "OK"} and res["skipped"] == 3
    why = world.execute("SELECT norm_reason FROM domains WHERE name='alive-site.pl'").fetchone()[0]
    assert "Tranco #3" in why
    res = skiplist.apply(world, {"skip.list": [], "skip.tranco_top": 2})   # правила прибрали → домени повертаються
    assert res["restored"] == 3 and res["total"] == 0
    world.execute("DELETE FROM popular_domains")


def test_web_pages_for_admin_and_member(world):
    from fastapi.testclient import TestClient

    from drophunter.web.app import app
    _user(world, "alice", sources=["a.pl"])
    _user(world, "boss", role="admin")
    with TestClient(app) as c:
        assert c.get("/", follow_redirects=False).status_code == 303          # без входу — на /login
        for who, admin in (("boss", True), ("alice", False)):
            c.cookies.clear()
            r = c.post("/login", data={"username": who, "password": "test-pass-123"}, follow_redirects=False)
            assert r.status_code == 303, r.text[:300]
            for url in ("/", "/uploads", "/runs", "/domains", "/domains?status=SKIPPED", "/watchlist",
                        "/results", "/results?tab=mine", "/results.csv", "/sources", "/account", "/reminders/count"):
                r = c.get(url)
                assert r.status_code == 200, (who, url, r.text[:500])
            for url in ("/settings", "/settings/spam", "/team"):
                assert c.get(url).status_code == (200 if admin else 403), (who, url)
            did = world.execute("SELECT id FROM domains WHERE name='example-drop.pl'").fetchone()[0]
            if admin:   # адмін без власних сайтів: у «Мої сайти» домену не бачить, в «Уся команда» — бачить
                assert c.get(f"/domains/{did}").status_code == 404
                c.post("/team/view", data={"all": "on", "back": "/"})
                assert c.get(f"/domains/{did}").status_code == 200
                assert "Уся команда" in c.get("/").text
            else:
                assert c.get(f"/domains/{did}").status_code == 200
        only_b = world.execute("""INSERT INTO domains (name, suffix, tld, norm_status) VALUES ('only-b.pl', 'pl', 'pl', 'OK')
                                  ON CONFLICT (name) DO UPDATE SET norm_status = 'OK' RETURNING id""").fetchone()
        world.execute("""INSERT INTO links (source_id, domain_id) SELECT id, %s FROM sources WHERE domain = 'b.pl'
                         ON CONFLICT DO NOTHING""", (only_b[0],))
        assert c.get(f"/domains/{only_b[0]}").status_code == 404     # чужі сайти учаснику не видно
        r = c.post("/runs", data={"scope": "names", "names": "example-drop.pl"}, follow_redirects=False)
        assert r.status_code in (303, 409)


def test_geo_rules():
    from drophunter import geo
    assert geo.from_zone("news.de") == "DE" and geo.from_zone("x.com.pl") == "PL" and geo.from_zone("site.com") is None
    assert geo.from_zone("site.io") is None and geo.from_zone("bbc.co.uk") == "GB"
    assert geo.clean("pl, it") == "IT,PL" and geo.clean("PL") == "PL" and geo.clean("p!") is None and geo.clean("") is None
    # зона головна: німецький сайт у польській пачці — DE
    assert geo.for_source("zeitung.de", "PL", None) == "DE"
    assert geo.for_source("zeitung.de", "PL", "PL") == "DE"
    # загальна зона: ГЕО пачки, а різні пачки → кілька ГЕО
    assert geo.for_source("news.com", "PL", None) == "PL"
    assert geo.for_source("news.com", "IT", "PL") == "IT,PL" and geo.is_mixed("IT,PL")
    assert geo.for_source("news.com", "PL", "PL") == "PL"


def test_prefilter_allows_zones_of_every_geo(world):
    from drophunter.pipeline.prefilter import zone_allowed
    from drophunter.settings_store import DEFAULTS
    s = {**DEFAULTS, "prefilter.zones_geo_cc": True}
    assert zone_allowed("it", ["IT", "PL"], s) and zone_allowed("pl", ["IT", "PL"], s)
    world.execute("UPDATE sources SET geo='IT,PL' WHERE domain='d.pl'")
    try:
        from drophunter.pipeline.prefilter import CANDIDATES_SQL
        rows = world.execute(CANDIDATES_SQL.replace("AND d.dns_candidate", "") + " HAVING d.name='multi-src.pl'").fetchall()
        assert rows and set(rows[0][6]) >= {"IT", "PL"}
    finally:
        world.execute("UPDATE sources SET geo='PL' WHERE domain='d.pl'")


def test_run_waits_out_short_registry_pause_and_finishes(world, monkeypatch):
    """Реєстр дав 429 з короткою паузою — прогін чекає і догортає відкладені, а не кидає їх."""
    from drophunter.pipeline import run as run_mod
    monkeypatch.setattr(run_mod, "AVAIL_WAIT_MINUTES", 10)
    waited = []

    def fake_wait(ctx, until):                     # «минула» пауза: знімаємо її з сервісу
        waited.append(until)
        world.execute("UPDATE service_state SET open_until = NULL, failures = 0")
    monkeypatch.setattr(run_mod, "wait_until", fake_wait)
    world.execute("UPDATE service_state SET open_until = NULL, failures = 0")
    replies = dict(FakeRegistryNet.REPLIES)
    state = {"n": 0}

    class Flaky(FakeRegistryNet):
        async def get(self, url):
            from drophunter.availability.net import HttpReply
            if "multi-src.pl" in url:
                state["n"] += 1
                if state["n"] == 1:                     # перший раз — ліміт на 2 хвилини
                    return HttpReply(429, "", {"retry-after": "120"})
                return HttpReply(200, '{"events":[]}', {})
            return HttpReply(*replies.get(url, (500, "no fixture", {})))
    from drophunter.availability import runner
    monkeypatch.setattr(runner, "NET_FACTORY", Flaky)
    rid = world.execute("""INSERT INTO runs (kind, status, params, stats) VALUES ('pipeline','queued', %s, '{}')
                           RETURNING id""", (psycopg_json({"only_avail": True, "force_avail": True,
                                                           "scope": {"kind": "names", "names": ["multi-src.pl"]}}),)).fetchone()[0]
    run_mod.run_pipeline(rid)
    status, av = world.execute("SELECT status, stats->'stages'->'avail' FROM runs WHERE id=%s", (rid,)).fetchone()
    assert waited and status == "done" and av["deferred"] == 0 and av["done"] == 1, av
    world.execute("UPDATE service_state SET open_until = NULL, failures = 0")


def test_paid_up_taken_domains_are_not_rechecked(world):
    """Зайнятий домен, оплачений ще на рік, реєстр не питаємо навіть у «перевірити все» — це економить ліміти."""
    from drophunter.pipeline.run import run_pipeline
    # лише два домени в черзі (інші тести лишають «вічну паузу» сервісу на деяких відповідях)
    saved = world.execute("SELECT id, prefilter_state FROM domains").fetchall()
    world.execute("""UPDATE domains SET prefilter_state = CASE WHEN name IN ('multi-src.pl', 'example-drop.pl')
                     THEN 'PASS' ELSE 'FAIL' END""")
    world.execute("UPDATE domains SET dns_state = 'NXDOMAIN' WHERE name IN ('multi-src.pl', 'example-drop.pl')")
    world.execute("""UPDATE domains SET avail_status = 'TAKEN', avail_checked_at = now() - interval '30 days',
                     avail_expires_at = now() + interval '1 year' WHERE name = 'multi-src.pl'""")
    world.execute("""UPDATE domains SET avail_status = 'TAKEN', avail_checked_at = now() - interval '30 days',
                     avail_expires_at = now() + interval '10 days' WHERE name = 'example-drop.pl'""")

    def run(scope):
        world.execute("UPDATE service_state SET open_until = NULL, failures = 0")
        FakeRegistryNet.calls = []
        rid = world.execute("""INSERT INTO runs (kind, status, params, stats) VALUES ('pipeline','queued', %s, '{}')
                               RETURNING id""", (psycopg_json({"only_avail": True, "force_avail": True,
                                                               "scope": scope}),)).fetchone()[0]
        t0 = world.execute("SELECT clock_timestamp()").fetchone()[0]
        run_pipeline(rid)
        return {n for (n,) in world.execute("SELECT name FROM domains WHERE avail_checked_at >= %s", (t0,)).fetchall()}

    checked = run({"kind": "all"})
    assert "multi-src.pl" not in checked and "example-drop.pl" in checked, checked
    # обраний вручну — перевіряємо завжди
    assert "multi-src.pl" in run({"kind": "names", "names": ["multi-src.pl"]})
    for did, pf in saved:
        world.execute("UPDATE domains SET prefilter_state = %s WHERE id = %s", (pf, did))


def test_newly_freed_badge_only_for_previously_taken(world):
    """«🆕 Нещодавно звільнився» — лише якщо домен раніше був зайнятий, а не просто вперше перевірений."""
    from drophunter import scoring
    from drophunter.settings_store import DEFAULTS
    ids = dict(world.execute("SELECT name, id FROM domains WHERE name IN ('lowdr-drop.pl', 'x.tk')").fetchall())
    world.execute("UPDATE domains SET avail_status = 'AVAILABLE' WHERE id = ANY(%s)", (list(ids.values()),))
    world.execute("""INSERT INTO domain_events (domain_id, kind, from_state, to_state) VALUES
                     (%s, 'availability', 'TAKEN', 'AVAILABLE'), (%s, 'availability', 'UNKNOWN', 'AVAILABLE')""",
                  (ids["lowdr-drop.pl"], ids["x.tk"]))
    scoring.rescore(world, {**DEFAULTS}, list(ids.values()))
    badges = dict(world.execute("SELECT name, badges FROM domains WHERE id = ANY(%s)", (list(ids.values()),)).fetchall())
    assert "new_drop" in badges["lowdr-drop.pl"] and "new_drop" not in (badges["x.tk"] or [])
    assert scoring.BADGES["new_drop"] == "🆕 Нещодавно звільнився"


def test_dynadot_answers_fast_and_covers_registry_pauses(world, monkeypatch):
    """З ключем Dynadot: вільний — одразу за відповіддю реєстру через Dynadot (NASK не питаємо);
    зайнятий, коли NASK на паузі, — пишемо «зайнятий (Dynadot)», а не відкладаємо."""
    from drophunter.pipeline.run import run_pipeline
    monkeypatch.setenv("DYNADOT_API_KEY", "test-key")
    monkeypatch.setitem(FakeRegistryNet.REPLIES, FakeRegistryNet.NASK + "multi-src.pl", (429, "", {"retry-after": "3600"}))
    monkeypatch.setattr(FakeRegistryNet, "DYNADOT", {
        "example-drop.pl": {"available": "yes", "premium": "no", "source": "registry", "confidence": "high"},
        "multi-src.pl": {"available": "no", "source": "registry", "confidence": "high"}})
    saved = world.execute("SELECT id, prefilter_state, avail_status FROM domains").fetchall()
    world.execute("""UPDATE domains SET prefilter_state = CASE WHEN name IN ('multi-src.pl', 'example-drop.pl')
                     THEN 'PASS' ELSE 'FAIL' END""")
    world.execute("""UPDATE domains SET dns_state = 'NXDOMAIN', avail_status = NULL, avail_expires_at = NULL
                     WHERE name IN ('multi-src.pl', 'example-drop.pl')""")
    world.execute("UPDATE service_state SET open_until = NULL, failures = 0")
    rid = world.execute("""INSERT INTO runs (kind, status, params, stats) VALUES ('pipeline','queued', %s, '{}')
                           RETURNING id""", (psycopg_json({"only_avail": True, "force_avail": True,
                                                           "scope": {"kind": "all"}}),)).fetchone()[0]
    run_pipeline(rid)
    got = {n: (st, src) for n, st, src in world.execute(
        "SELECT name, avail_status, avail_source FROM domains WHERE name IN ('multi-src.pl', 'example-drop.pl')")}
    assert got["example-drop.pl"] == ("AVAILABLE", "dynadot"), got
    assert got["multi-src.pl"] == ("TAKEN", "dynadot"), got
    assert not any(c.endswith("/example-drop.pl") for c in FakeRegistryNet.calls if "dns.pl" in c)
    stats = world.execute("SELECT stats FROM runs WHERE id = %s", (rid,)).fetchone()[0]
    assert stats["stages"]["avail"]["deferred"] == 0
    for did, pf, av in saved:
        world.execute("UPDATE domains SET prefilter_state = %s WHERE id = %s", (pf, did))


def test_dynadot_taken_vs_public_free_is_unknown(world, monkeypatch):
    """Dynadot «зайнятий», а RDAP+WHOIS «вільний» → не «вільний», а «невідомо, перевірте вручну»."""
    from drophunter.pipeline.run import run_pipeline
    monkeypatch.setenv("DYNADOT_API_KEY", "test-key")
    monkeypatch.setattr(FakeRegistryNet, "DYNADOT", {"example-drop.pl": {"available": "no", "source": "registry"}})
    saved = world.execute("SELECT id, prefilter_state FROM domains").fetchall()
    world.execute("UPDATE domains SET prefilter_state = CASE WHEN name = 'example-drop.pl' THEN 'PASS' ELSE 'FAIL' END")
    world.execute("UPDATE domains SET dns_state = 'NXDOMAIN' WHERE name = 'example-drop.pl'")
    world.execute("UPDATE service_state SET open_until = NULL, failures = 0")
    rid = world.execute("""INSERT INTO runs (kind, status, params, stats) VALUES ('pipeline','queued', %s, '{}')
                           RETURNING id""", (psycopg_json({"only_avail": True, "force_avail": True,
                                                           "scope": {"kind": "all"}}),)).fetchone()[0]
    run_pipeline(rid)
    st = world.execute("SELECT avail_status FROM domains WHERE name = 'example-drop.pl'").fetchone()[0]
    assert st == "UNKNOWN"
    for did, pf in saved:
        world.execute("UPDATE domains SET prefilter_state = %s WHERE id = %s", (pf, did))
