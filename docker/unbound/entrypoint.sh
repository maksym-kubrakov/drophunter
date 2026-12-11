#!/bin/sh
# DNS_UPSTREAM=recursive (за замовчуванням, сервер) — Unbound сам обходить кореневі/авторитетні сервери.
# DNS_UPSTREAM=tls (Docker Desktop на Mac/Windows) — пересилання на публічні резолвери по DNS-over-TLS:
#   кілька постійних TCP-з'єднань замість тисяч UDP-«потоків», які вичерпують ліміт файлів Docker Desktop.
set -e
CONF=/etc/unbound/unbound.conf
if [ "$DNS_UPSTREAM" = "tls" ]; then
  echo "unbound: режим DNS-over-TLS (пересилання на Cloudflare/Quad9/Google)"
  cp /etc/unbound/unbound.conf /tmp/unbound.conf
  cat /etc/unbound/forward-tls.conf >> /tmp/unbound.conf
  CONF=/tmp/unbound.conf
else
  echo "unbound: рекурсивний режим"
fi
exec unbound -d -c "$CONF"
