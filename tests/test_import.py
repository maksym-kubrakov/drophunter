"""Інтеграційний тест імпорту. Потрібна порожня тестова БД (TEST_DATABASE_URL), інакше пропускається."""
import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL не задано")


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    os.environ["DATA_DIR"] = str(tmp_path_factory.mktemp("data"))
    from drophunter import config
    config.DATA_DIR = __import__("pathlib").Path(os.environ["DATA_DIR"])
    config.UPLOAD_DIR = config.DATA_DIR / "uploads"
    import psycopg
    with psycopg.connect(config.PG_CONNINFO, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True,
                   env={**os.environ, "DATABASE_URL": os.environ["TEST_DATABASE_URL"]})
    from drophunter.db import pg_connect
    with pg_connect() as conn:
        yield conn


def test_import_and_idempotency(db, fixtures_dir):
    from drophunter.cli import import_path
    a = fixtures_dir / "antyweb.pl-linked-domains-subdomains_2026-11-26_16-14-57.csv"
    o = fixtures_dir / "onet.pl-linked-domains-subdomains_2026-11-20_10-00-00.csv"
    import_path(a)
    n1 = db.execute("SELECT count(*) FROM domains").fetchone()[0]
    assert n1 > 100
    # той самий файл удруге — пропускається
    assert "вже імпортовано" in import_path(a)
    assert db.execute("SELECT count(*) FROM domains").fetchone()[0] == n1

    import_path(o)
    srcs = dict(db.execute("SELECT domain, geo FROM sources").fetchall())
    assert srcs == {"antyweb.pl": "PL", "onet.pl": "PL"}
    # спільний домен → 2 джерела; субдомени злиті в один registrable
    d = db.execute("SELECT sources_count, max_dr, norm_status FROM domains WHERE name='example-drop.pl'").fetchone()
    assert d == (2, 20, "OK")
    hosts = db.execute("""SELECT l.hosts, l.links_from_target FROM links l JOIN domains d ON d.id=l.domain_id
                          JOIN sources s ON s.id=l.source_id WHERE d.name='example-drop.pl' AND s.domain='antyweb.pl'""").fetchone()
    assert sorted(hosts[0]) == ["blog.example-drop.pl", "www.example-drop.pl"]
    assert hosts[1] == 7  # 3 + 4
    st = dict(db.execute("SELECT name, norm_status FROM domains WHERE name IN "
                         "('m.in','uokik.gov.pl','xn--dyurnet-xwb.pl','blogspot.com')").fetchall())
    assert st == {"m.in": "INVALID", "uokik.gov.pl": "EXCLUDED", "xn--dyurnet-xwb.pl": "OK", "blogspot.com": "EXCLUDED"}


def test_reimport_updates_links_not_duplicates(db):
    from drophunter.importer.importer import import_upload
    uid = db.execute("SELECT id FROM uploads WHERE source_domain='antyweb.pl'").fetchone()[0]
    before = db.execute("SELECT count(*) FROM links").fetchone()[0]
    res = import_upload(uid)
    assert res["new_domains"] == 0
    assert db.execute("SELECT count(*) FROM links").fetchone()[0] == before
