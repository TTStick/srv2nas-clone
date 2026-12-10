from __future__ import annotations

import logging
import shutil
import time

import db
from config import BACKUP_ROOT, LOG_DIR
from utils import ValidationError, ensure_within, validate_local_subdir

logger = logging.getLogger(__name__)

DEFAULT_LOG_RETENTION_DAYS = 90
DEFAULT_PARTIAL_RETENTION_DAYS = 30


def _retention(key: str, default: int, minimum: int, maximum: int) -> int:
    raw = db.get_setting(key)
    try:
        value = int(raw) if raw is not None else default
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def log_retention_days() -> int:
    return _retention("log_retention_days", DEFAULT_LOG_RETENTION_DAYS, 1, 3650)


def partial_retention_days() -> int:
    return _retention("partial_retention_days", DEFAULT_PARTIAL_RETENTION_DAYS, 1, 365)


def cleanup_logs(days: int) -> tuple[int, int]:
    cutoff = time.time() - days * 86400
    active = {
        int(row["id"])
        for row in db.fetchall("SELECT id FROM runs WHERE status IN ('queued', 'running')")
    }
    removed = 0
    failed = 0
    for path in LOG_DIR.glob("run_*.log"):
        try:
            run_id = int(path.stem.split("_", 1)[1])
        except (IndexError, ValueError):
            continue
        if run_id in active:
            continue
        try:
            if path.stat().st_mtime >= cutoff:
                continue
            path.unlink()
            removed += 1
        except OSError:
            failed += 1
    return removed, failed


def cleanup_partials(days: int) -> tuple[int, int]:
    cutoff = time.time() - days * 86400
    removed = 0
    failed = 0
    active_jobs = {
        int(row["job_id"])
        for row in db.fetchall(
            "SELECT job_id FROM runs WHERE status IN ('queued', 'running') AND job_id IS NOT NULL"
        )
    }
    jobs = db.fetchall("SELECT id, local_subdir FROM jobs")
    for job in jobs:
        if int(job["id"]) in active_jobs:
            continue
        try:
            job_dir = ensure_within(BACKUP_ROOT, BACKUP_ROOT / validate_local_subdir(job["local_subdir"]))
        except (ValidationError, OSError) as exc:
            logger.warning("Skip cleanup for job %s: %s", job["id"], exc)
            continue
        if not job_dir.is_dir():
            continue
        for entry in job_dir.iterdir():
            if entry.is_symlink() or not entry.is_dir():
                continue
            if not (entry.name.startswith(".") and entry.name.endswith(".partial")):
                continue
            try:
                if entry.stat().st_mtime >= cutoff:
                    continue
                ensure_within(job_dir, entry)
                shutil.rmtree(entry)
                removed += 1
            except OSError:
                failed += 1
            except Exception:
                failed += 1
    return removed, failed


def cleanup_all() -> dict:
    log_days = log_retention_days()
    partial_days = partial_retention_days()
    logs_removed, logs_failed = cleanup_logs(log_days)
    partials_removed, partials_failed = cleanup_partials(partial_days)
    return {
        "log_days": log_days,
        "partial_days": partial_days,
        "logs_removed": logs_removed,
        "logs_failed": logs_failed,
        "partials_removed": partials_removed,
        "partials_failed": partials_failed,
    }


def auto_cleanup() -> None:
    """Best-effort startup cleanup. Never blocks application startup."""
    try:
        summary = cleanup_all()
        if any(
            summary[key]
            for key in ("logs_removed", "partials_removed", "logs_failed", "partials_failed")
        ):
            logger.info("Maintenance cleanup: %s", summary)
    except Exception:
        logger.exception("Maintenance cleanup failed")
