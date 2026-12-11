#!/bin/sh
# Щоденний дамп БД у ./backups, зберігаються останні $BACKUP_KEEP_DAYS днів.
set -e
KEEP="${BACKUP_KEEP_DAYS:-14}"
while true; do
  f="/backups/drophunter-$(date +%Y-%m-%d_%H-%M).sql.gz"
  echo "$(date) бекап → $f"
  if pg_dump -h postgres -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner | gzip > "$f.tmp"; then
    mv "$f.tmp" "$f"
  else
    echo "ПОМИЛКА бекапу"; rm -f "$f.tmp"
  fi
  find /backups -name 'drophunter-*.sql.gz' -mtime +"$KEEP" -delete
  sleep 86400
done
