from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger

import backup_engine
import db
import maintenance
from config import APP_TIMEZONE
from utils import cron_for_schedule, parse_iso, previous_schedule_time, utc_now_iso

logger = logging.getLogger(__name__)


class BackupScheduler:
    def __init__(self) -> None:
        self._scheduler = BackgroundScheduler(
            timezone=APP_TIMEZONE,
            job_defaults={
                "coalesce": True,
                "max_instances": 1,
                "misfire_grace_time": 3600,
            },
        )
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="backup")
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self._scheduler.start()
        self._started = True
        self.sync_regular_jobs()
        self.restore_one_off_runs()
        self.catch_up_missed()
        self._scheduler.add_job(
            maintenance.auto_cleanup,
            trigger=CronTrigger(hour=4, minute=30, timezone=APP_TIMEZONE),
            id="maintenance:daily",
            replace_existing=True,
        )

    def shutdown(self) -> None:
        if self._started:
            self._scheduler.shutdown(wait=False)
            self._started = False
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _submit(self, run_id: int) -> None:
        self._executor.submit(backup_engine.execute_run, run_id)

    def _create_run(self, job_id: int, trigger: str, status: str, scheduled_for: str | None = None) -> int | None:
        with db.db() as conn:
            job = conn.execute("SELECT id, name FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if job is None:
                return None
            cursor = conn.execute(
                """INSERT INTO runs (job_id, job_name, trigger, status, scheduled_for, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (job_id, job["name"], trigger, status, scheduled_for, utc_now_iso()),
            )
            return int(cursor.lastrowid)

    def _has_active_run(self, job_id: int) -> bool:
        row = db.fetchone(
            "SELECT id FROM runs WHERE job_id = ? AND status IN ('queued', 'running') LIMIT 1",
            (job_id,),
        )
        return row is not None

    def enqueue_manual(self, job_id: int) -> tuple[int | None, str | None]:
        if self._has_active_run(job_id):
            return None, "该任务已有备份正在排队或运行"
        run_id = self._create_run(job_id, "manual", "queued")
        if run_id is None:
            return None, "任务不存在"
        self._submit(run_id)
        return run_id, None

    def sync_regular_jobs(self) -> None:
        for job in self._scheduler.get_jobs():
            if job.id.startswith("regular:"):
                self._scheduler.remove_job(job.id)
        for row in db.fetchall("SELECT * FROM jobs WHERE enabled = 1"):
            try:
                trigger = CronTrigger(
                    timezone=APP_TIMEZONE,
                    **cron_for_schedule(
                        row["schedule_type"],
                        row["schedule_time"],
                        row["schedule_weekdays"],
                    ),
                )
            except Exception:
                logger.exception("Invalid schedule for job %s", row["id"])
                continue
            self._scheduler.add_job(
                self._fire_regular,
                trigger=trigger,
                id=f"regular:{row['id']}",
                replace_existing=True,
                kwargs={"job_id": int(row["id"])},
            )

    def _fire_regular(self, job_id: int) -> None:
        with db.db() as conn:
            job = conn.execute("SELECT enabled FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if job is None or not job["enabled"]:
            return
        if self._has_active_run(job_id):
            logger.warning("Skip scheduled backup for job %s: another run is active", job_id)
            return
        run_id = self._create_run(job_id, "schedule", "queued")
        if run_id is not None:
            self._submit(run_id)

    def schedule_once(self, job_id: int, when: datetime) -> int | None:
        if when.tzinfo is None:
            when = when.replace(tzinfo=APP_TIMEZONE)
        scheduled_for = when.astimezone(timezone.utc).isoformat(timespec="seconds")
        run_id = self._create_run(job_id, "once", "scheduled", scheduled_for)
        if run_id is None:
            return None
        self._scheduler.add_job(
            self._fire_once,
            trigger=DateTrigger(run_date=when.astimezone(APP_TIMEZONE), timezone=APP_TIMEZONE),
            id=f"once:{run_id}",
            replace_existing=True,
            kwargs={"run_id": run_id},
        )
        return run_id

    def _fire_once(self, run_id: int) -> None:
        with db.db() as conn:
            updated = conn.execute(
                "UPDATE runs SET status = 'queued' WHERE id = ? AND status = 'scheduled'",
                (run_id,),
            )
            if updated.rowcount != 1:
                return
        self._submit(run_id)

    def restore_one_off_runs(self) -> None:
        now = datetime.now(timezone.utc)
        rows = db.fetchall("SELECT * FROM runs WHERE status = 'scheduled' ORDER BY scheduled_for ASC")
        for row in rows:
            scheduled = parse_iso(row["scheduled_for"])
            if scheduled is None:
                db.execute(
                    "UPDATE runs SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                    (utc_now_iso(), "预约时间无效", row["id"]),
                )
                continue
            if scheduled <= now:
                if now - scheduled <= timedelta(days=7):
                    logger.info("Running missed one-off backup %s immediately", row["id"])
                    self._fire_once(int(row["id"]))
                else:
                    db.execute(
                        "UPDATE runs SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                        (utc_now_iso(), "服务离线时间过长，预约备份已错过", row["id"]),
                    )
                continue
            self._scheduler.add_job(
                self._fire_once,
                trigger=DateTrigger(run_date=scheduled, timezone=APP_TIMEZONE),
                id=f"once:{row['id']}",
                replace_existing=True,
                kwargs={"run_id": int(row["id"])},
            )

    def cancel_scheduled_run(self, run_id: int) -> bool:
        with db.db() as conn:
            updated = conn.execute(
                "UPDATE runs SET status = 'canceled', finished_at = ?, error = ? WHERE id = ? AND status = 'scheduled'",
                (utc_now_iso(), "用户取消预约", run_id),
            )
            if updated.rowcount != 1:
                return False
        try:
            self._scheduler.remove_job(f"once:{run_id}")
        except Exception:
            logger.debug("One-off scheduler job already removed: %s", run_id, exc_info=True)
        return True

    def catch_up_missed(self) -> None:
        """Run one catch-up backup if a schedule slot was missed during downtime.

        Only jobs that have run at least once are considered. A 24-hour window
        avoids unexpectedly starting very old work when the NAS was off for days.
        """
        now = datetime.now(APP_TIMEZONE)
        rows = db.fetchall("SELECT * FROM jobs WHERE enabled = 1 AND catch_up = 1")
        for job in rows:
            last_run = parse_iso(job["last_run_at"])
            if last_run is None:
                continue
            try:
                previous = previous_schedule_time(
                    job["schedule_type"],
                    job["schedule_time"],
                    job["schedule_weekdays"],
                    now,
                )
            except (TypeError, ValueError):
                logger.warning("Cannot calculate missed schedule for job %s", job["id"])
                continue
            missed_seconds = (now - previous).total_seconds()
            if missed_seconds < 0 or missed_seconds > 86400:
                continue
            if last_run >= previous:
                continue
            active = db.fetchone(
                """SELECT id FROM runs
                   WHERE job_id = ? AND status IN ('scheduled', 'queued', 'running')
                   LIMIT 1""",
                (int(job["id"]),),
            )
            if active is not None:
                continue
            run_id = self._create_run(int(job["id"]), "catchup", "queued")
            if run_id is not None:
                logger.info(
                    "Catch-up backup queued for job %s (missed %s)",
                    job["id"],
                    previous.isoformat(timespec="seconds"),
                )
                self._submit(run_id)

    def next_run_for_job(self, job_id: int) -> datetime | None:
        times: list[datetime] = []
        job = self._scheduler.get_job(f"regular:{job_id}")
        if job is not None and job.next_run_time is not None:
            times.append(job.next_run_time)
        row = db.fetchone(
            "SELECT MIN(scheduled_for) AS next_time FROM runs WHERE job_id = ? AND status = 'scheduled'",
            (job_id,),
        )
        if row and row["next_time"]:
            parsed = parse_iso(row["next_time"])
            if parsed:
                times.append(parsed)
        if not times:
            return None
        return min(times).astimezone(APP_TIMEZONE)

    def next_runs_map(self) -> dict[int, datetime]:
        rows = db.fetchall("SELECT id FROM jobs")
        result: dict[int, datetime] = {}
        for row in rows:
            next_run = self.next_run_for_job(int(row["id"]))
            if next_run:
                result[int(row["id"])] = next_run
        return result
