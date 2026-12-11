"""Інтеграційний тест воронки (DNS на фейковому резолвері → кандидати → префільтр).
Потрібна тестова БД (TEST_DATABASE_URL), інакше пропускається."""
import asyncio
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

    async def get(self, url):
        from drophunter.availability.net import HttpReply
        FakeRegistryNet.calls.append(url)
        code, text, headers = self.REPLIES.get(url, (500, "no fixture", {}))
        return HttpReply(code, text, headers)

    async def whois(self, server, query):
        raise ConnectionError("whois у тестах вимкнено")


@pytest.fixture(autouse=True)
def fake_registries(monkeypatch):
    from drophunter.availability import runner
    monkeypatch.setattr(runner, "NET_FACTORY", FakeRegistryNet)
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
    assert raw == 1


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
