#!/bin/bash
# DropHunter: запуск на Mac (подвійний клік; якщо macOS не дає — правий клік → Відкрити)
cd "$(dirname "$0")"
echo "=== DropHunter: запуск ==="
if ! command -v docker >/dev/null; then echo "Docker не знайдено. Встановіть Docker Desktop: https://www.docker.com/products/docker-desktop/"; read -r; exit 1; fi
if ! docker info >/dev/null 2>&1; then echo "Docker Desktop не запущений. Запустіть його і спробуйте ще раз."; read -r; exit 1; fi
if [ ! -f .env ]; then
  echo "Створюю .env з випадковими паролями..."
  r() { LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c "$1"; }
  sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(r 24)/" -e "s/^SECRET_KEY=.*/SECRET_KEY=$(r 48)/" \
      -e "s/^ADMIN_PASSWORD=.*/ADMIN_PASSWORD=$(r 12)/" -e "s/^DNS_UPSTREAM=.*/DNS_UPSTREAM=tls/" .env.example > .env
fi
# Docker Desktop не витримує власної DNS-рекурсії (тисячі UDP-з'єднань) → DNS-over-TLS
grep -q '^DNS_UPSTREAM=' .env || printf '\n# Docker Desktop: DNS через DNS-over-TLS (див. .env.example)\nDNS_UPSTREAM=tls\n' >> .env
mkdir -p data backups
docker compose up -d --build || { echo "Помилка. Якщо «port is already allocated» — поставте в .env HTTP_PORT=8080 і запустіть ще раз."; read -r; exit 1; }
PORT=$(grep '^HTTP_PORT=' .env | cut -d= -f2); PORT=${PORT:-80}
echo; echo "Готово! Панель: http://localhost:$PORT"
grep -E '^ADMIN_(USERNAME|PASSWORD)=' .env; echo "(логін і пароль збережені у файлі .env)"
open "http://localhost:$PORT"
read -r -p "Enter — закрити вікно"
