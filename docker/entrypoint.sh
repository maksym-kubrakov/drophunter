#!/bin/sh
# Точка входу контейнера: web | worker | <будь-яка команда>
set -e

wait_db() {
  echo "Чекаю на базу даних..."
  i=0
  until python -c "import psycopg, drophunter.config as c; psycopg.connect(c.PG_CONNINFO).close()" 2>/dev/null; do
    i=$((i+1)); [ "$i" -gt 60 ] && { echo "База даних недоступна"; exit 1; }
    sleep 2
  done
}

case "$1" in
  web)
    wait_db
    echo "Міграції схеми..."
    alembic upgrade head
    if ! python -c "import psycopg, drophunter.config as c; conn=psycopg.connect(c.PG_CONNINFO); \
r=conn.execute(\"select to_regclass('procrastinate_jobs')\").fetchone()[0]; exit(0 if r else 1)"; then
      echo "Створюю таблиці черги задач..."
      procrastinate --app=drophunter.tasks.app schema --apply
    fi
    python -m drophunter.cli ensure-admin
    exec uvicorn drophunter.web.app:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'
    ;;
  worker)
    wait_db
    echo "Чекаю, поки веб застосує міграції..."
    until python -c "import psycopg, drophunter.config as c; conn=psycopg.connect(c.PG_CONNINFO); \
r=conn.execute(\"select to_regclass('procrastinate_jobs')\").fetchone()[0]; exit(0 if r else 1)" 2>/dev/null; do
      sleep 3
    done
    exec procrastinate --app=drophunter.tasks.app worker --concurrency=4
    ;;
  *)
    exec "$@"
    ;;
esac
