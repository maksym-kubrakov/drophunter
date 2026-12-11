FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/data CONFIG_DIR=/app/config PYTHONPATH=/app
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN sed -i "s/\r$//" docker/*.sh && chmod +x docker/entrypoint.sh && useradd -m -u 1000 app && mkdir -p /data && chown app /data
USER app

ENTRYPOINT ["docker/entrypoint.sh"]
CMD ["web"]
