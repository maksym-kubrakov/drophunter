"""Фонові задачі (Procrastinate: черга живе в PostgreSQL, переживає рестарти)."""
import logging

import procrastinate

from drophunter import config
from drophunter.importer import importer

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
