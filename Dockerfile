FROM python:3.12-alpine

ARG APP_UID=1000
ARG APP_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/data \
    BACKUP_ROOT=/backups \
    APP_BIND_HOST=0.0.0.0 \
    APP_PORT=8787 \
    APP_TIMEZONE=Asia/Shanghai \
    HOME=/data/home

RUN apk add --no-cache \
        ca-certificates \
        openssh-client \
        rsync \
        sshpass \
        tzdata

RUN addgroup -g "${APP_GID}" -S app \
    && adduser -u "${APP_UID}" -G app -S -D -H -h /data/home -s /sbin/nologin app

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && (python -m pip uninstall -y pip setuptools wheel || true)

COPY app.py config.py db.py security.py ssh_ops.py backup_engine.py scheduler.py utils.py \
     notifications.py maintenance.py snapshots.py ./
COPY templates ./templates
COPY static ./static
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN mkdir -p /data /backups /data/home \
    && chown -R app:app /data /backups /app \
    && chmod 755 /usr/local/bin/docker-entrypoint.sh

USER ${APP_UID}:${APP_GID}
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=5)"

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["python", "app.py"]
