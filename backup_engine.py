from __future__ import annotations

import json
import os
import shutil
import threading
import traceback
from datetime import datetime
from pathlib import Path

import db
import notifications
import ssh_ops
from config import BACKUP_ROOT, LOG_DIR
from utils import (
    APP_TIMEZONE,
    SNAPSHOT_RE,
    ValidationError,
    ensure_within,
    human_size,
    parse_excludes,
    source_label,
    utc_now_iso,
    validate_bwlimit,
    validate_local_subdir,
    validate_remote_path,
    validate_retention,
)

MAX_LOG_BYTES = 20 * 1024 * 1024

_job_locks: dict[int, threading.Lock] = {}
_job_locks_guard = threading.Lock()


class BackupError(RuntimeError):
    pass


class RunLog:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(path, "w", encoding="utf-8", buffering=1)
        self._lock = threading.Lock()
        self._bytes = 0
        self._truncated = False

    def __call__(self, message: str) -> None:
        message = str(message).replace("\r", "")
        message = "".join(ch for ch in message if ch == "\t" or ord(ch) >= 32)
        line = f"[{datetime.now(APP_TIMEZONE).strftime('%H:%M:%S')}] {message}\n"
        data = line.encode("utf-8", errors="replace")
        with self._lock:
            if self._truncated:
                return
            if self._bytes + len(data) > MAX_LOG_BYTES:
                self._handle.write("\n[日志超过 20MB，后续输出已省略]\n")
                self._truncated = True
                return
            self._handle.write(line)
            self._bytes += len(data)

    def close(self) -> None:
        with self._lock:
            try:
                self._handle.close()
            except OSError:
                pass


def _job_lock(job_id: int) -> threading.Lock:
    with _job_locks_guard:
        lock = _job_locks.get(job_id)
        if lock is None:
            lock = threading.Lock()
            _job_locks[job_id] = lock
        return lock


def _finish_run(
    run_id: int,
    status: str,
    error: str | None,
    snapshot_path: str | None,
    size_bytes: int | None,
) -> None:
    db.execute(
        """UPDATE runs
           SET status = ?, finished_at = ?, snapshot_path = ?, size_bytes = ?, error = ?
           WHERE id = ?""",
        (status, utc_now_iso(), snapshot_path, size_bytes, error, run_id),
    )


def _fail(
    run_id: int,
    job_id: int | None,
    message: str,
    log: RunLog | None = None,
    snapshot_path: Path | None = None,
) -> None:
    if log:
        log(f"失败：{message}")
    failed_path = str(snapshot_path) if snapshot_path is not None and snapshot_path.exists() else None
    _finish_run(run_id, "failed", message[:4000], failed_path, None)
    if job_id is not None:
        db.execute(
            "UPDATE jobs SET last_status = 'failed', last_run_at = ? WHERE id = ?",
            (utc_now_iso(), job_id),
        )
    notify_ok, notify_detail = notifications.notify_run(run_id)
    if not notify_ok and log:
        log(f"警告：通知发送失败：{notify_detail}")


def _directory_size(path: Path) -> int:
    total = 0
    seen: set[tuple[int, int]] = set()
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            total += info.st_size
            key = (info.st_dev, info.st_ino)
            if entry.is_dir(follow_symlinks=False):
                stack.append(Path(entry.path))
            elif info.st_nlink > 1:
                if key in seen:
                    total -= info.st_size
                else:
                    seen.add(key)
    return total


def _snapshot_dirs(job_dir: Path) -> list[Path]:
    try:
        entries = list(job_dir.iterdir())
    except OSError:
        return []
    snapshots = [entry for entry in entries if entry.is_dir() and SNAPSHOT_RE.fullmatch(entry.name)]
    return sorted(snapshots, key=lambda path: path.name)


def _apply_retention(job_dir: Path, retention: int, log: RunLog) -> None:
    snapshots = _snapshot_dirs(job_dir)
    excess = len(snapshots) - retention
    if excess <= 0:
        return
    for old in snapshots[:excess]:
        try:
            ensure_within(job_dir, old)
            shutil.rmtree(old)
            log(f"按保留策略删除旧快照：{old.name}")
        except OSError as exc:
            log(f"警告：无法删除旧快照 {old.name}：{exc}")


def _load_job_sources(job) -> list[str]:
    try:
        raw = json.loads(job["sources"])
    except (TypeError, ValueError) as exc:
        raise BackupError("任务中的远程目录配置损坏") from exc
    if not isinstance(raw, list) or not raw:
        raise BackupError("任务没有配置远程目录")
    result = []
    for item in raw:
        if not isinstance(item, str):
            raise BackupError("任务中的远程目录配置损坏")
        result.append(validate_remote_path(item))
    return result


def execute_run(run_id: int) -> None:
    with db.db() as conn:
        run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None or run["status"] != "queued":
        return

    job_id = run["job_id"]
    if job_id is None:
        _fail(run_id, None, "备份任务已被删除")
        return
    with db.db() as conn:
        job = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        server = None
        if job is not None:
            server = conn.execute("SELECT * FROM servers WHERE id = ?", (job["server_id"],)).fetchone()
    if job is None:
        _fail(run_id, None, "备份任务已被删除")
        return
    if server is None:
        _fail(run_id, job_id, "任务关联的服务器已被删除")
        return

    log_path = LOG_DIR / f"run_{run_id}.log"
    log = RunLog(log_path)
    lock = _job_lock(int(job_id))
    acquired = lock.acquire(blocking=False)
    if not acquired:
        log("另一个备份正在运行，本次已跳过")
        log.close()
        _fail(run_id, int(job_id), "上一次备份尚未结束，本次未执行")
        return

    snapshot_path: Path | None = None
    try:
        with db.db() as conn:
            updated = conn.execute(
                "UPDATE runs SET status = 'running', started_at = ?, log_path = ? WHERE id = ? AND status = 'queued'",
                (utc_now_iso(), str(log_path), run_id),
            )
            if updated.rowcount != 1:
                log("任务状态已变化，取消执行")
                return

        trigger_label = {
            "manual": "手动",
            "schedule": "定时",
            "once": "单次预约",
            "catchup": "错过补跑",
        }.get(run["trigger"], run["trigger"])
        log(f"备份开始：{job['name']}（{trigger_label}）")
        log(f"服务器：{server['name']}（{server['username']}@{server['host']}:{server['port']}）")
        log(f"NAS 目标根目录：{BACKUP_ROOT}")
        try:
            usage = shutil.disk_usage(BACKUP_ROOT)
            log(f"备份盘剩余空间：{usage.free / (1024 ** 3):.1f} GB")
        except OSError:
            pass

        sources = _load_job_sources(job)
        local_subdir = validate_local_subdir(job["local_subdir"])
        retention = validate_retention(job["retention"])
        excludes = parse_excludes(job["excludes"] or "")
        bwlimit_kb = validate_bwlimit(job["bwlimit_kb"] or 0)
        compress = bool(job["compress"])
        job_dir = ensure_within(BACKUP_ROOT, BACKUP_ROOT / local_subdir)
        job_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(job_dir, 0o700)

        rsync_raw, rsync_version = ssh_ops.remote_rsync_version(server)
        log(f"远程 rsync：{rsync_raw}")
        if rsync_version is None or rsync_version < (3, 0):
            raise BackupError(
                "服务器上的 rsync 版本过旧（需 rsync >= 3.0 以支持安全参数保护）。"
                "请先升级服务器上的 rsync 再备份。"
            )

        pre_command = (job["pre_command"] or "").strip()
        if pre_command:
            ssh_ops.run_pre_command(server, pre_command, log)

        kinds: list[tuple[str, str, str]] = []
        used_labels: set[str] = set()
        for remote_path in sources:
            kind = ssh_ops.remote_path_kind(server, remote_path)
            if kind not in {"dir", "file"}:
                raise BackupError(f"远程路径不存在或不是普通文件/目录：{remote_path}")
            label = source_label(remote_path, used_labels)
            kinds.append((remote_path, kind, label))
            log(f"远程源：{remote_path} → {label}/（{kind}）")

        timestamp = datetime.now(APP_TIMEZONE).strftime("%Y%m%d-%H%M%S")
        final_path = job_dir / timestamp
        if final_path.exists():
            final_path = job_dir / f"{timestamp}-r{run_id}"
        staging_path = job_dir / f".{timestamp}-r{run_id}.partial"
        if staging_path.exists():
            shutil.rmtree(staging_path)
        staging_path.mkdir(parents=True, mode=0o700)
        snapshot_path = staging_path

        previous = _snapshot_dirs(job_dir)
        previous_dir = previous[-1] if previous else None
        if previous_dir:
            log(f"使用增量硬链接基线：{previous_dir.name}")

        for remote_path, kind, label in kinds:
            destination = staging_path / label
            destination.mkdir(mode=0o700)
            link_dest = None
            if previous_dir:
                candidate = previous_dir / label
                if candidate.is_dir():
                    link_dest = candidate
            returncode = ssh_ops.rsync_pull(
                server,
                remote_path,
                destination,
                link_dest,
                kind == "dir",
                log,
                excludes=excludes,
                bwlimit_kb=bwlimit_kb,
                compress=compress,
            )
            if returncode != 0:
                raise BackupError(f"拉取 {remote_path} 失败，rsync 退出码 {returncode}")

        if final_path.exists():
            raise BackupError(f"目标快照已存在：{final_path.name}")
        os.replace(staging_path, final_path)
        snapshot_path = final_path
        size_bytes = _directory_size(final_path)
        log(f"快照完成：{final_path}")
        log(f"快照大小：{human_size(size_bytes)}（硬链接计入当前快照）")
        _apply_retention(job_dir, retention, log)

        _finish_run(run_id, "success", None, str(final_path), size_bytes)
        db.execute(
            "UPDATE jobs SET last_status = 'success', last_run_at = ? WHERE id = ?",
            (utc_now_iso(), job_id),
        )
        notify_ok, notify_detail = notifications.notify_run(run_id)
        if not notify_ok:
            log(f"警告：通知发送失败：{notify_detail}")
        log("备份成功")
    except (BackupError, ValidationError, ssh_ops.SSHError, OSError, ValueError) as exc:
        _fail(run_id, int(job_id), str(exc), log, snapshot_path=snapshot_path)
    except Exception as exc:  # defensive: a background task must never die silently
        log("发生未预期错误：\n" + traceback.format_exc())
        _fail(run_id, int(job_id), f"未预期错误：{exc}", log, snapshot_path=snapshot_path)
    finally:
        log.close()
        if acquired:
            lock.release()
