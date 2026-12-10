#!/bin/sh
set -eu
umask 077

if [ "$(id -u)" = "0" ]; then
    echo "ERROR: PullVault refuses to run as root; set a non-zero PUID/PGID." >&2
    exit 1
fi

if ! getent passwd "$(id -u)" >/dev/null 2>&1; then
    echo "ERROR: container UID $(id -u) has no passwd entry." >&2
    echo "Set PUID/PGID in .env and rebuild: docker compose build --no-cache && docker compose up -d" >&2
    exit 1
fi

export HOME="${DATA_DIR:-/data}/home"
mkdir -p "$HOME" 2>/dev/null || true
exec "$@"
