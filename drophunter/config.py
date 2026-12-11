"""Налаштування з оточення (.env). Тут лише те, що потрібно для запуску;
бізнесові налаштування (пороги, ваги, бюджети) живуть у БД/YAML."""
import os
from pathlib import Path

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql+psycopg://drophunter:drophunter@localhost:5432/drophunter"
)
# Та сама БД у форматі libpq (для psycopg напряму та Procrastinate)
PG_CONNINFO = DATABASE_URL.replace("postgresql+psycopg://", "postgresql://")

SECRET_KEY = os.environ.get("SECRET_KEY", "dev-insecure-change-me")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
DATA_DIR = Path(os.environ.get("DATA_DIR", "./data"))
UPLOAD_DIR = DATA_DIR / "uploads"
CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", Path(__file__).resolve().parent.parent / "config"))
# Кукі сесії лише по HTTPS (вмикайте, коли панель за доменом з HTTPS)
SECURE_COOKIES = os.environ.get("SECURE_COOKIES", "0") == "1"

# Рекурсивний DNS-резолвер (у docker-compose — сервіс unbound)
DNS_RESOLVER = os.environ.get("DNS_RESOLVER", "127.0.0.1")
DNS_PORT = int(os.environ.get("DNS_PORT", "53"))
