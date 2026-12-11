"""Фонові задачі (Procrastinate: черга живе в PostgreSQL, переживає рестарти)."""
import logging

import procrastinate

from drophunter import config
from drophunter.importer import importer
from drophunter.pipeline import run as pipeline_run

log = logging.getLogger("drophunter.tasks")

app = procrastinate.App(
    connector=procrastinate.PsycopgConnector(conninfo=config.PG_CONNINFO),
    import_paths=["drophunter.tasks"],
)

# Повтори на випадок тимчасових збоїв БД; помилки у файлі обробляються всередині задачі
_retry = procrastinate.RetryStrategy(max_attempts=3, exponential_wait=5)


@app.task(name="analyze_upload", queue="import", lock="import", retry=_retry)
def analyze_upload(upload_id: int) -> None:
    importer.analyze_upload(upload_id)


@app.task(name="import_upload", queue="import", lock="import", retry=_retry)
def import_upload(upload_id: int) -> None:
    try:
        importer.import_upload(upload_id)
    except Exception as e:
        importer.mark_failed(upload_id, f"Помилка імпорту: {e}")
        raise


@app.task(name="run_pipeline", queue="pipeline", lock="pipeline")
def run_pipeline(run_id: int) -> None:
    pipeline_run.run_pipeline(run_id)


@app.task(name="check_domains", queue="avail", lock="avail_recheck")
def check_domains(domain_ids: list[int]) -> None:
    """«Перевірити ще раз зараз» — доступність конкретних доменів поза прогоном."""
    from drophunter.availability import runner
    from drophunter.db import pg_connect
    with pg_connect() as conn:
        conn.autocommit = True
        runner.check_ids(conn, domain_ids)


@app.periodic(cron="40 8 * * *", periodic_id="nask_deleted_daily")  # ≈ 09:40 за Варшавою (список о ~08:15)
@app.task(name="nask_deleted", queue="avail", lock="nask_list")
def nask_deleted(timestamp: int, force: bool = False) -> None:
    """Щоденний список видалених .pl від NASK → збіги перевіряємо одразу."""
    from drophunter.availability import nask_list
    from drophunter.db import pg_connect
    with pg_connect() as conn:
        conn.autocommit = True
        res = nask_list.fetch_and_apply(conn, force=force)
    if res.get("matched_ids"):
        check_domains.defer(domain_ids=res["matched_ids"])


@app.task(name="renormalize", queue="import", lock="import")
def renormalize() -> None:
    importer.renormalize_all()
    _apply_skip()


def _apply_skip() -> dict:
    from drophunter import skiplist
    from drophunter.db import SessionLocal, pg_connect
    from drophunter.settings_store import all_settings
    with SessionLocal() as db:
        s = all_settings(db)
    with pg_connect() as conn:
        conn.autocommit = True
        return skiplist.apply(conn, s)


@app.task(name="tranco_refresh", queue="import", lock="tranco")
def tranco_refresh() -> None:
    """Оновити рейтинг популярних сайтів (Tranco) і перепозначити домени. Лише за кнопкою або в прогоні."""
    from drophunter import skiplist
    from drophunter.db import SessionLocal, pg_connect
    from drophunter.settings_store import all_settings, set_setting
    with SessionLocal() as db:
        s = all_settings(db)
    with pg_connect() as conn:
        conn.autocommit = True
        try:
            skiplist.refresh_tranco(conn, s)
        except Exception as e:  # noqa: BLE001
            with SessionLocal() as db:
                set_setting(db, "skip.tranco_error", f"{type(e).__name__}: {e}"[:300])
            raise
        with SessionLocal() as db:
            set_setting(db, "skip.tranco_error", "")
        skiplist.apply(conn, s)


@app.task(name="ahrefs_fetch", queue="ahrefs", lock="ahrefs")
def ahrefs_fetch(domain_ids: list[int]) -> None:
    """«Оновити з Ahrefs» для окремих доменів (з картки). Бюджет місяця дотримується."""
    from drophunter import scoring
    from drophunter.ahrefs import conf, stage
    from drophunter.db import SessionLocal, pg_connect
    from drophunter.settings_store import all_settings, set_setting
    with SessionLocal() as db:
        s = all_settings(db)
    result = {"ids": domain_ids}
    with pg_connect() as conn:
        conn.autocommit = True
        rows = conn.execute("SELECT id, name FROM domains WHERE id = ANY(%s)", (domain_ids,)).fetchall()
        budget = max(0.0, float(s["ahrefs.budget_month"]) - stage.month_used(conn))
        try:
            p = stage.run(conn, rows, conf.api_key(s), budget)
            result.update(p.as_dict())
        except stage.AhrefsStop as e:
            result["error"] = str(e)
        scoring.rescore(conn, s, [r[0] for r in rows])
    with SessionLocal() as db:
        set_setting(db, "ahrefs.last_manual", result)


@app.periodic(cron="*/10 * * * *", periodic_id="schedule_tick")
@app.task(name="schedule_tick", queue="schedule", lock="schedule")
def schedule_tick(timestamp: int) -> None:
    """Раз на 10 хв: чи не час запланованого прогону."""
    from drophunter import schedule
    from drophunter.db import SessionLocal, pg_connect
    from drophunter.settings_store import all_settings
    with SessionLocal() as db:
        s = all_settings(db)
    with pg_connect() as conn:
        conn.autocommit = True
        rid = schedule.tick(conn, s)
    if rid:
        run_pipeline.defer(run_id=rid)
