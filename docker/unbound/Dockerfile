FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends unbound ldnsutils \
    && rm -rf /var/lib/apt/lists/* /etc/unbound/unbound.conf.d/*
COPY unbound.conf /etc/unbound/unbound.conf
EXPOSE 53/udp 53/tcp
HEALTHCHECK --interval=30s --timeout=5s CMD drill @127.0.0.1 nic.cz NS >/dev/null || exit 1
CMD ["unbound", "-d", "-c", "/etc/unbound/unbound.conf"]
