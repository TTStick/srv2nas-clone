"""Application paths and runtime settings.

Environment variables (all optional outside Docker):
  DATA_DIR         private app state (database, keys, logs)
  BACKUP_ROOT      root directory for backup snapshots
  APP_TIMEZONE     IANA timezone used for schedules and display
  APP_PORT         HTTP port
  SETUP_TOKEN      fixed first-run setup code (otherwise generated)
"""
from __future__ import annotations

import os
from pathlib import Path
from zoneinfo import ZoneInfo

PROJECT_ROOT = Path(__file__).resolve().parent

DATA_DIR = Path(os.environ.get("DATA_DIR", PROJECT_ROOT / "data")).resolve()
BACKUP_ROOT = Path(os.environ.get("BACKUP_ROOT", PROJECT_ROOT / "backups")).resolve()
APP_TIMEZONE_NAME = os.environ.get("APP_TIMEZONE", "Asia/Shanghai")
APP_TIMEZONE = ZoneInfo(APP_TIMEZONE_NAME)
APP_PORT = int(os.environ.get("APP_PORT", "8787"))

DB_PATH = DATA_DIR / "backup.db"
KEY_DIR = DATA_DIR / "keys"
KNOWN_HOSTS_DIR = DATA_DIR / "known_hosts"
LOG_DIR = DATA_DIR / "logs"
TMP_DIR = DATA_DIR / "tmp"
HOME_DIR = DATA_DIR / "home"
SECRET_KEY_PATH = DATA_DIR / "secret_key"
FERNET_KEY_PATH = DATA_DIR / "fernet.key"
SETUP_TOKEN_PATH = DATA_DIR / "setup_token"

MAX_PRIVATE_KEY_BYTES = 64 * 1024
MAX_REMOTE_PATHS = 20
MAX_LOG_TAIL = 400_000


def ensure_directories() -> None:
    for path in (
        DATA_DIR,
        BACKUP_ROOT,
        KEY_DIR,
        KNOWN_HOSTS_DIR,
        LOG_DIR,
        TMP_DIR,
        HOME_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    os.chmod(KEY_DIR, 0o700)
    os.chmod(KNOWN_HOSTS_DIR, 0o700)
    os.chmod(LOG_DIR, 0o700)
    os.chmod(TMP_DIR, 0o700)
    os.chmod(HOME_DIR, 0o700)
