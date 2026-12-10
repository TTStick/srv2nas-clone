from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

import db
from security import decrypt_secret
from utils import format_local, human_size, utc_now_iso, validate_http_url

logger = logging.getLogger(__name__)

TRIGGER_LABELS = {
    "manual": "手动",
    "schedule": "定时",
    "once": "单次预约",
    "catchup": "错过补跑",
}


def _enabled(key: str, default: bool) -> bool:
    value = db.get_setting(key)
    if value is None:
        return default
    return value == "1"


def webhook_url() -> str | None:
    token = db.get_setting("notify_webhook_url_enc")
    if not token:
        return None
    url = decrypt_secret(token)
    if not url:
        return None
    try:
        return validate_http_url(url, "通知地址") or None
    except Exception:
        return None


def config() -> dict:
    return {
        "configured": bool(webhook_url()),
        "on_failure": _enabled("notify_on_failure", True),
        "on_success": _enabled("notify_on_success", False),
        "on_recovery": _enabled("notify_on_recovery", True),
        "console_url": (db.get_setting("console_url", "") or "").rstrip("/"),
    }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not let a webhook redirect the NAS into an internal address.
        return None


def _post(payload: dict) -> tuple[bool, str]:
    url = webhook_url()
    if not url:
        return True, "未配置通知地址"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "PullVault/1.1",
        },
    )
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        # Scheme is restricted to http/https by webhook_url().
        with opener.open(request, timeout=10) as response:  # nosec B310
            response.read(512)
            if 200 <= response.status < 300:
                return True, f"HTTP {response.status}"
            return False, f"通知服务返回 HTTP {response.status}"
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read(300).decode("utf-8", errors="replace")
        except Exception:
            detail = ""
        return False, f"HTTP {exc.code}：{detail}".strip()
    except Exception as exc:
        return False, str(exc)


def _base_payload(event: str, title: str, message: str, run: dict | None = None) -> dict:
    cfg = config()
    payload = {
        "event": event,
        "title": title,
        "message": message,
        "source": "PullVault",
        "timestamp": format_local(utc_now_iso()),
    }
    if cfg["console_url"]:
        payload["console_url"] = cfg["console_url"]
    if run is not None:
        payload.update(
            {
                "run_id": run.get("id"),
                "job_name": run.get("job_name"),
                "status": run.get("status"),
                "trigger": run.get("trigger"),
                "started_at": format_local(run.get("started_at")),
                "finished_at": format_local(run.get("finished_at")),
                "error": (run.get("error") or "")[:1000],
                "snapshot_path": run.get("snapshot_path"),
                "size_bytes": run.get("size_bytes"),
                "size_human": human_size(run.get("size_bytes")),
            }
        )
        if cfg["console_url"] and run.get("id"):
            payload["console_url"] = f"{cfg['console_url']}/runs/{run['id']}"
    return {key: value for key, value in payload.items() if value is not None}


def notify_run(run_id: int) -> tuple[bool, str]:
    """Send a notification for a finished run. Never raises."""
    try:
        run_row = db.fetchone("SELECT * FROM runs WHERE id = ?", (run_id,))
        if run_row is None:
            return True, "运行记录不存在"
        run = dict(run_row)
        if run["status"] not in {"success", "failed"}:
            return True, "运行尚未结束"
        cfg = config()
        if not cfg["configured"]:
            return True, "未配置通知地址"

        if run["status"] == "failed":
            if not cfg["on_failure"]:
                return True, "失败通知未启用"
            event = "backup_failed"
            title = f"备份失败：{run['job_name']}"
        else:
            previous = None
            if run["job_id"] is not None:
                previous = db.fetchone(
                    """SELECT status FROM runs
                       WHERE job_id = ? AND id < ? AND status IN ('success', 'failed')
                       ORDER BY id DESC LIMIT 1""",
                    (run["job_id"], run_id),
                )
            if previous is not None and previous["status"] == "failed" and cfg["on_recovery"]:
                event = "backup_recovered"
                title = f"备份恢复：{run['job_name']}"
            elif cfg["on_success"]:
                event = "backup_success"
                title = f"备份成功：{run['job_name']}"
            else:
                return True, "成功通知未启用"

        job = db.fetchone("SELECT * FROM jobs WHERE id = ?", (run["job_id"],)) if run["job_id"] else None
        server = db.fetchone("SELECT * FROM servers WHERE id = ?", (job["server_id"],)) if job else None
        lines = [
            f"任务：{run['job_name']}",
            f"触发：{TRIGGER_LABELS.get(run['trigger'], run['trigger'])}",
            f"状态：{'成功' if run['status'] == 'success' else '失败'}",
            f"开始：{format_local(run['started_at'])}",
            f"结束：{format_local(run['finished_at'])}",
            f"大小：{human_size(run['size_bytes'])}",
        ]
        if server:
            lines.append(f"服务器：{server['name']}（{server['host']}:{server['port']}）")
        if run["error"]:
            lines.append(f"错误：{run['error'][:1500]}")
        payload = _base_payload(event, title, "\n".join(lines), run)
        return _post(payload)
    except Exception as exc:
        logger.exception("Notification failed for run %s", run_id)
        return False, str(exc)


def send_test() -> tuple[bool, str]:
    if not config()["configured"]:
        return False, "尚未配置通知地址"
    payload = _base_payload(
        "test",
        "PullVault 测试通知",
        "这是一条来自 PullVault 的测试通知。如果你收到它，Webhook 配置正常。",
    )
    return _post(payload)
