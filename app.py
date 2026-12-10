from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import logging
import os
import posixpath
import re
import secrets
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote, urlsplit

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    Response,
    send_file,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException

import db
import snapshots as snapshot_store
import ssh_ops
from config import (
    APP_PORT,
    APP_TIMEZONE,
    APP_TIMEZONE_NAME,
    BACKUP_ROOT,
    DATA_DIR,
    LOG_DIR,
    MAX_LOG_TAIL,
    MAX_PRIVATE_KEY_BYTES,
    SETUP_TOKEN_PATH,
    ensure_directories,
)
import maintenance
import notifications
from scheduler import BackupScheduler
from security import (
    decrypt_secret,
    encrypt_secret,
    hash_password,
    load_secret_key,
    verify_password,
)
from utils import (
    ValidationError,
    describe_schedule,
    format_local,
    human_size,
    parse_excludes,
    parse_iso,
    parse_remote_paths,
    validate_bwlimit,
    validate_days,
    validate_host,
    validate_http_url,
    validate_job_name,
    validate_local_subdir,
    validate_port,
    validate_retention,
    validate_schedule,
    validate_server_name,
    validate_username,
    utc_now,
    utc_now_iso,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logging.getLogger("apscheduler").setLevel(logging.WARNING)
logger = logging.getLogger("vaultpull")
APP_VERSION = "1.2.0"
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))

ensure_directories()
app = Flask(__name__)
app.secret_key = load_secret_key()
app.config.update(
    SESSION_COOKIE_NAME="vaultpull_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

backup_scheduler = BackupScheduler()


def _static_version() -> str:
    digest = hashlib.sha256()
    for name in ("style.css", "app.js"):
        with open(os.path.join(app.static_folder or "", name), "rb") as handle:
            digest.update(handle.read())
    return digest.hexdigest()[:12]


ASSET_VERSION = _static_version()

STATUS_LABELS = {
    "scheduled": "已预约",
    "queued": "排队中",
    "running": "运行中",
    "success": "成功",
    "failed": "失败",
    "canceled": "已取消",
}
TRIGGER_LABELS = {
    "manual": "手动",
    "schedule": "定时",
    "once": "单次预约",
    "catchup": "错过补跑",
}
WEEKDAY_LABELS = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]

_login_attempts: dict[str, tuple[int, float]] = {}
_login_lock = threading.Lock()
LOGIN_WINDOW = 15 * 60
LOGIN_MAX_ATTEMPTS = 10


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------


def _user_count() -> int:
    row = db.fetchone("SELECT COUNT(*) AS count FROM users")
    return int(row["count"]) if row else 0


def _ensure_setup_token() -> str | None:
    if _user_count() > 0:
        try:
            SETUP_TOKEN_PATH.unlink()
        except FileNotFoundError:
            pass
        return None
    token = (os.environ.get("SETUP_TOKEN") or "").strip()
    if not token:
        try:
            token = SETUP_TOKEN_PATH.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            token = ""
    if not token:
        token = secrets.token_urlsafe(12)
        SETUP_TOKEN_PATH.write_text(token, encoding="utf-8")
        os.chmod(SETUP_TOKEN_PATH, 0o600)
    return token


def _initialise() -> None:
    db.init_db()
    db.recover_interrupted_runs()
    token = _ensure_setup_token()
    if token:
        logger.warning("=" * 64)
        logger.warning("首次安装码: %s", token)
        logger.warning("打开 Web 页面后输入此安装码创建管理员。安装完成后该码失效。")
        logger.warning("=" * 64)
    logger.info("数据目录: %s", DATA_DIR)
    logger.info("备份根目录: %s", BACKUP_ROOT)
    logger.info("时区: %s", APP_TIMEZONE_NAME)
    backup_scheduler.start()
    maintenance.auto_cleanup()
    atexit.register(backup_scheduler.shutdown)


_initialise()


# ---------------------------------------------------------------------------
# Template helpers and security
# ---------------------------------------------------------------------------


def _csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def _check_csrf() -> None:
    expected = session.get("_csrf")
    supplied = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
    if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
        logger.warning(
            "AUDIT csrf_failure ip=%s endpoint=%s",
            request.remote_addr or "-",
            request.endpoint or "-",
        )
        abort(400, description="安全校验失败，请刷新页面后重试")


def _safe_next(target: str | None) -> str:
    if not target:
        return url_for("dashboard")
    decoded = unquote(target)
    if (
        not decoded.startswith("/")
        or decoded.startswith("//")
        or "\\" in decoded
        or any(ord(ch) < 32 for ch in decoded)
    ):
        return url_for("dashboard")
    parsed = urlsplit(decoded)
    if parsed.scheme or parsed.netloc:
        return url_for("dashboard")
    if ".." in parsed.path.split("/"):
        return url_for("dashboard")
    if posixpath.normpath(parsed.path).startswith("//"):
        return url_for("dashboard")
    return target


def _current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.fetchone("SELECT id, username, created_at FROM users WHERE id = ?", (int(user_id),))


def _known_user() -> bool:
    return _user_count() > 0


def _audit(action: str, target: str = "") -> None:
    """Security-relevant events go to container logs, never with secrets."""
    user = getattr(g, "user", None)
    actor = user["username"] if user else "anonymous"
    target = (target or "-")[:120]
    logger.info(
        "AUDIT actor=%s ip=%s action=%s target=%s",
        actor,
        request.remote_addr or "-",
        action,
        target,
    )


def _allow_login_attempt(ip: str) -> bool:
    """Consume one attempt before password verification (race-safe)."""
    now = time.monotonic()
    with _login_lock:
        if len(_login_attempts) > 4096:
            expired = [key for key, (_, reset) in _login_attempts.items() if now >= reset]
            for key in expired:
                _login_attempts.pop(key, None)
        count, reset = _login_attempts.get(ip, (0, now + LOGIN_WINDOW))
        if now >= reset:
            count, reset = 0, now + LOGIN_WINDOW
        if count >= LOGIN_MAX_ATTEMPTS:
            return False
        _login_attempts[ip] = (count + 1, reset)
        return True


def _clear_login_attempts(ip: str) -> None:
    with _login_lock:
        _login_attempts.pop(ip, None)


@app.before_request
def _guard():
    endpoint = request.endpoint or ""
    if endpoint in {"static", "healthz"}:
        return None

    if not _known_user():
        if endpoint in {"setup", "login"}:
            if request.method == "POST":
                _check_csrf()
            return None
        return redirect(url_for("setup"))

    g.user = _current_user()
    if g.user is None and session.get("user_id"):
        session.clear()
    if endpoint in {"login", "setup"}:
        if g.user is not None:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            _check_csrf()
        return None
    if g.user is None:
        if request.method == "GET" and not request.path.startswith("/static/"):
            return redirect(url_for("login", next=request.path))
        return redirect(url_for("login"))
    if request.method == "POST":
        _check_csrf()
    return None


@app.after_request
def _security_headers(response):
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    if app.config.get("SESSION_COOKIE_SECURE"):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000"
        )
    if request.endpoint != "static":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.context_processor
def _inject_helpers():
    return {
        "csrf_token": _csrf_token,
        "current_user": getattr(g, "user", None),
        "app_timezone": APP_TIMEZONE_NAME,
        "asset_version": ASSET_VERSION,
    }


@app.template_filter("dt")
def _filter_dt(value, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return format_local(value, fmt)


@app.template_filter("size")
def _filter_size(value) -> str:
    return human_size(value)


@app.template_filter("duration")
def _filter_duration(start, end) -> str:
    start_dt = parse_iso(start)
    end_dt = parse_iso(end)
    if not start_dt or not end_dt:
        return "—"
    seconds = max(0, int((end_dt - start_dt).total_seconds()))
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"


@app.template_filter("status_zh")
def _filter_status(value: str) -> str:
    return STATUS_LABELS.get(value, value)


@app.template_filter("trigger_zh")
def _filter_trigger(value: str) -> str:
    return TRIGGER_LABELS.get(value, value)


@app.template_filter("weekdays_zh")
def _filter_weekdays(value: str) -> str:
    try:
        return "、".join(WEEKDAY_LABELS[int(day)] for day in value.split(",") if day != "")
    except (ValueError, IndexError):
        return value


KEY_SOURCE_LABELS = {
    "generated": "容器自动生成",
    "imported": "导入私钥",
    "unknown": "已配置",
}


def _trusted_count(server: dict) -> int:
    return len(ssh_ops.trusted_host_keys(server))


def _key_type_label(public_key: str | None) -> str:
    if not public_key:
        return "未配置"
    key_type = public_key.strip().split()[0] if public_key.strip() else ""
    if key_type == "ssh-ed25519":
        return "Ed25519"
    if key_type == "ssh-rsa":
        return "RSA"
    if key_type.startswith("ecdsa-sha2-"):
        return "ECDSA"
    if key_type.startswith("sk-ssh-ed25519"):
        return "Ed25519-SK"
    if key_type.startswith("sk-ecdsa-"):
        return "ECDSA-SK"
    return key_type or "未知"


def _key_source_label(value: str | None) -> str:
    return KEY_SOURCE_LABELS.get(value or "unknown", value or "已配置")


app.jinja_env.globals["trusted_count"] = _trusted_count
app.jinja_env.globals["key_type_label"] = _key_type_label
app.jinja_env.globals["key_source_label"] = _key_source_label


def _get_server(server_id: int) -> dict:
    row = db.fetchone("SELECT * FROM servers WHERE id = ?", (server_id,))
    if row is None:
        abort(404)
    return dict(row)


def _get_job(job_id: int) -> dict:
    row = db.fetchone(
        """SELECT j.*, s.name AS server_name, s.host AS server_host, s.port AS server_port,
                  s.username AS server_username, s.auth_type AS server_auth_type,
                  s.host_keys AS server_host_keys
           FROM jobs j JOIN servers s ON s.id = j.server_id
           WHERE j.id = ?""",
        (job_id,),
    )
    if row is None:
        abort(404)
    return dict(row)


def _get_run(run_id: int) -> dict:
    row = db.fetchone("SELECT * FROM runs WHERE id = ?", (run_id,))
    if row is None:
        abort(404)
    return dict(row)


def _parse_sources(job: dict) -> list[str]:
    try:
        value = json.loads(job.get("sources") or "[]")
        return [str(item) for item in value]
    except (TypeError, ValueError):
        return []


def _log_tail(run: dict) -> str:
    path = LOG_DIR / f"run_{int(run['id'])}.log"
    if not path.is_file():
        return ""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > MAX_LOG_TAIL:
                handle.seek(size - MAX_LOG_TAIL)
                data = "\n[仅显示最后 400KB]\n".encode("utf-8") + handle.read()
            else:
                data = handle.read()
        return data.decode("utf-8", errors="replace")
    except OSError as exc:
        return f"无法读取日志：{exc}"


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if _known_user():
        return redirect(url_for("login"))
    errors: list[str] = []
    form = {"username": "admin"}
    if request.method == "POST":
        form["username"] = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("password_confirm") or ""
        setup_code = (request.form.get("setup_code") or "").strip()
        expected = _ensure_setup_token()
        if not expected or not hmac.compare_digest(setup_code, expected):
            errors.append("安装码不正确，请查看容器启动日志")
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,32}", form["username"]):
            errors.append("用户名需为 3-32 位字母、数字、点、下划线或短横线")
        if len(password) < 10:
            errors.append("密码至少需要 10 个字符")
        if password != confirm:
            errors.append("两次输入的密码不一致")
        if not errors:
            db.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (form["username"], hash_password(password), utc_now_iso()),
            )
            _audit("setup_admin", form["username"])
            try:
                SETUP_TOKEN_PATH.unlink()
            except FileNotFoundError:
                pass
            session.clear()
            user = db.fetchone("SELECT id, username FROM users WHERE username = ?", (form["username"],))
            session["user_id"] = user["id"]
            session["_csrf"] = secrets.token_urlsafe(32)
            session.permanent = True
            flash("管理员已创建，欢迎使用", "success")
            return redirect(url_for("dashboard"))
    return render_template("setup.html", errors=errors, form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    if not _known_user():
        return redirect(url_for("setup"))
    errors: list[str] = []
    username = ""
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip = request.remote_addr or "unknown"
        if not _allow_login_attempt(ip):
            errors.append("登录尝试过于频繁，请 15 分钟后再试")
        else:
            user = db.fetchone("SELECT * FROM users WHERE username = ?", (username,))
            if user is None:
                # Keep password checking cost similar for unknown users.
                verify_password(DUMMY_PASSWORD_HASH, password)
                _audit("login_failed")
                errors.append("用户名或密码错误")
            elif verify_password(user["password_hash"], password):
                _clear_login_attempts(ip)
                session.clear()
                session["user_id"] = user["id"]
                session["_csrf"] = secrets.token_urlsafe(32)
                session.permanent = True
                g.user = user
                _audit("login_success", user["username"])
                return redirect(_safe_next(request.args.get("next")))
            else:
                _audit("login_failed")
                errors.append("用户名或密码错误")
    return render_template("login.html", errors=errors, username=username)


@app.post("/logout")
def logout():
    _audit("logout")
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------


@app.get("/")
def dashboard():
    since = (utc_now() - timedelta(days=7)).isoformat(timespec="seconds")
    stats = {
        "servers": db.fetchone("SELECT COUNT(*) AS n FROM servers")["n"],
        "jobs": db.fetchone("SELECT COUNT(*) AS n FROM jobs")["n"],
        "enabled": db.fetchone("SELECT COUNT(*) AS n FROM jobs WHERE enabled = 1")["n"],
        "success_7d": db.fetchone(
            "SELECT COUNT(*) AS n FROM runs WHERE status = 'success' AND finished_at >= ?", (since,)
        )["n"],
        "failed_7d": db.fetchone(
            "SELECT COUNT(*) AS n FROM runs WHERE status = 'failed' AND finished_at >= ?", (since,)
        )["n"],
        "active": db.fetchone(
            "SELECT COUNT(*) AS n FROM runs WHERE status IN ('queued', 'running')"
        )["n"],
    }
    jobs = [
        dict(row)
        for row in db.fetchall(
            """SELECT j.*, s.name AS server_name, s.host AS server_host, s.port AS server_port
               FROM jobs j JOIN servers s ON s.id = j.server_id
               ORDER BY j.enabled DESC, j.id ASC"""
        )
    ]
    next_runs = backup_scheduler.next_runs_map()
    upcoming = [value for value in next_runs.values() if value]
    next_overall = min(upcoming) if upcoming else None
    recent_runs = [
        dict(row)
        for row in db.fetchall(
            """SELECT r.*, j.name AS current_job_name
               FROM runs r LEFT JOIN jobs j ON j.id = r.job_id
               ORDER BY r.id DESC LIMIT 10"""
        )
    ]
    try:
        usage = shutil.disk_usage(BACKUP_ROOT)
        disk = {
            "free": usage.free,
            "total": usage.total,
            "used_percent": round((usage.used / usage.total) * 100) if usage.total else 0,
        }
    except OSError:
        disk = None
    return render_template(
        "dashboard.html",
        stats=stats,
        jobs=jobs,
        next_runs=next_runs,
        next_overall=next_overall,
        recent_runs=recent_runs,
        disk=disk,
        backup_root=str(BACKUP_ROOT),
    )


# ---------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------


def _read_private_key_upload() -> str:
    uploaded = request.files.get("private_key_file")
    if uploaded and uploaded.filename:
        data = uploaded.read(MAX_PRIVATE_KEY_BYTES + 1)
        if len(data) > MAX_PRIVATE_KEY_BYTES:
            raise ValidationError("私钥文件过大")
        return data.decode("utf-8", errors="replace")
    return request.form.get("private_key") or ""


def _validate_server_form() -> tuple[dict, list[str]]:
    errors: list[str] = []
    values = {
        "name": (request.form.get("name") or "").strip(),
        "host": (request.form.get("host") or "").strip(),
        "port": (request.form.get("port") or "22").strip(),
        "username": (request.form.get("username") or "").strip(),
        "auth_type": request.form.get("auth_type") or "key",
    }
    try:
        values["name"] = validate_server_name(values["name"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        values["host"] = validate_host(values["host"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        values["port"] = validate_port(values["port"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        values["username"] = validate_username(values["username"])
    except ValidationError as exc:
        errors.append(str(exc))
    if values["auth_type"] not in {"key", "password"}:
        errors.append("认证方式无效")
    return values, errors


def _server_form_template(server: dict | None, values: dict, errors: list[str]):
    return render_template(
        "server_form.html",
        server=server,
        form=values,
        errors=errors,
        has_host_keys=bool(server and _trusted_count(server)),
    )


@app.get("/servers")
def servers():
    rows = [
        dict(row)
        for row in db.fetchall(
            """SELECT s.*, (SELECT COUNT(*) FROM jobs j WHERE j.server_id = s.id) AS job_count
               FROM servers s ORDER BY s.id DESC"""
        )
    ]
    return render_template("servers.html", servers=rows)


@app.route("/servers/new", methods=["GET", "POST"])
def server_new():
    values = {
        "name": "",
        "host": "",
        "port": "22",
        "username": "root",
        "auth_type": "key",
    }
    errors: list[str] = []
    if request.method == "POST":
        values, errors = _validate_server_form()
        password = request.form.get("password") or ""
        try:
            private_key = _read_private_key_upload()
        except ValidationError as exc:
            errors.append(str(exc))
            private_key = ""
        if values["auth_type"] == "password" and not password:
            errors.append("请填写 SSH 密码")
        if errors:
            return _server_form_template(None, values, errors)
        now = utc_now_iso()
        password_enc = encrypt_secret(password) if values["auth_type"] == "password" else None
        server_id = db.execute(
            """INSERT INTO servers
               (name, host, port, username, auth_type, password_enc, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                values["name"],
                values["host"],
                values["port"],
                values["username"],
                values["auth_type"],
                password_enc,
                now,
                now,
            ),
        )
        try:
            if values["auth_type"] == "key":
                key_info = (
                    ssh_ops.save_private_key(server_id, private_key)
                    if private_key.strip()
                    else ssh_ops.generate_keypair(server_id)
                )
                db.execute(
                    """UPDATE servers
                       SET private_key_file = ?, public_key = ?, key_fingerprint = ?,
                           key_source = ?, key_updated_at = ?
                       WHERE id = ?""",
                    (
                        key_info["private_key_file"],
                        key_info["public_key"],
                        key_info["key_fingerprint"],
                        key_info["source"],
                        now,
                        server_id,
                    ),
                )
                _audit(
                    "key_import" if key_info["source"] == "imported" else "key_generate",
                    values["name"],
                )
        except Exception as exc:
            db.execute("DELETE FROM servers WHERE id = ?", (server_id,))
            ssh_ops.remove_server_artifacts(server_id)
            errors.append(str(exc))
            return _server_form_template(None, values, errors)
        _audit("server_create", values["name"])
        flash("服务器已添加。请先扫描并信任主机指纹，再测试连接。", "success")
        return redirect(url_for("server_detail", server_id=server_id))
    return _server_form_template(None, values, errors)


@app.get("/keys")
def key_management():
    rows = [dict(row) for row in db.fetchall("SELECT * FROM servers ORDER BY id DESC")]
    missing_files = 0
    generated = 0
    imported = 0
    for server in rows:
        key_file = ssh_ops.key_file_info(server)
        server["key_file"] = key_file
        server["key_type_name"] = _key_type_label(server.get("public_key"))
        server["key_source_name"] = _key_source_label(server.get("key_source"))
        server["host_trusted_count"] = _trusted_count(server)
        server["key_configured"] = bool(
            server.get("private_key_file") or server.get("public_key")
        )
        if server["key_configured"] and not key_file["present"]:
            missing_files += 1
        if server.get("key_source") == "generated":
            generated += 1
        elif server.get("key_source") == "imported":
            imported += 1
    stats = {
        "servers": len(rows),
        "keys": sum(1 for server in rows if server["key_configured"]),
        "generated": generated,
        "imported": imported,
        "missing": missing_files,
        "untrusted": sum(1 for server in rows if not server["host_trusted_count"]),
    }
    return render_template(
        "keys.html",
        servers=rows,
        stats=stats,
        key_dir=str(ssh_ops.KEY_DIR),
    )


@app.get("/servers/<int:server_id>")
def server_detail(server_id: int):
    return _render_server_detail(_get_server(server_id))


def _render_server_detail(server: dict, scanned_keys: list[dict] | None = None):
    job_rows = db.fetchall("SELECT id, name FROM jobs WHERE server_id = ? ORDER BY id", (server["id"],))
    trusted = ssh_ops.trusted_host_keys(server)
    return render_template(
        "server_detail.html",
        server=server,
        trusted_keys=trusted,
        scanned_keys=scanned_keys or [],
        jobs=job_rows,
        key_file=ssh_ops.key_file_info(server),
    )


@app.route("/servers/<int:server_id>/edit", methods=["GET", "POST"])
def server_edit(server_id: int):
    server = _get_server(server_id)
    values = {
        "name": server["name"],
        "host": server["host"],
        "port": server["port"],
        "username": server["username"],
        "auth_type": server["auth_type"],
    }
    errors: list[str] = []
    if request.method == "POST":
        values, errors = _validate_server_form()
        password = request.form.get("password") or ""
        try:
            private_key = _read_private_key_upload()
        except ValidationError as exc:
            errors.append(str(exc))
            private_key = ""
        if values["auth_type"] == "password" and not password and not server["password_enc"]:
            errors.append("请填写 SSH 密码")
        if errors:
            return _server_form_template(server, values, errors)

        host_changed = values["host"] != server["host"] or values["port"] != server["port"]
        updates = {
            "name": values["name"],
            "host": values["host"],
            "port": values["port"],
            "username": values["username"],
            "auth_type": values["auth_type"],
            "updated_at": utc_now_iso(),
        }
        try:
            if values["auth_type"] == "password" and password:
                updates["password_enc"] = encrypt_secret(password)
            if values["auth_type"] == "key":
                if private_key.strip():
                    key_info = ssh_ops.save_private_key(server_id, private_key)
                elif not ssh_ops.has_private_key(server):
                    key_info = ssh_ops.generate_keypair(server_id)
                else:
                    key_info = None
                if key_info:
                    updates.update(
                        {
                            "private_key_file": key_info["private_key_file"],
                            "public_key": key_info["public_key"],
                            "key_fingerprint": key_info["key_fingerprint"],
                            "key_source": key_info["source"],
                            "key_updated_at": utc_now_iso(),
                        }
                    )
                    _audit(
                        "key_import" if key_info["source"] == "imported" else "key_generate",
                        values["name"],
                    )
        except Exception as exc:
            errors.append(str(exc))
            return _server_form_template(server, values, errors)

        if host_changed:
            updates["host_keys"] = "[]"
        db.execute(
            """UPDATE servers
               SET name = ?, host = ?, port = ?, username = ?, auth_type = ?,
                   password_enc = ?, private_key_file = ?, public_key = ?,
                   key_fingerprint = ?, key_source = ?, key_updated_at = ?,
                   host_keys = ?, updated_at = ?
               WHERE id = ?""",
            (
                values["name"],
                values["host"],
                values["port"],
                values["username"],
                values["auth_type"],
                updates.get("password_enc", server["password_enc"]),
                updates.get("private_key_file", server["private_key_file"]),
                updates.get("public_key", server["public_key"]),
                updates.get("key_fingerprint", server["key_fingerprint"]),
                updates.get("key_source", server["key_source"]),
                updates.get("key_updated_at", server["key_updated_at"]),
                updates.get("host_keys", server["host_keys"]),
                updates["updated_at"],
                server_id,
            ),
        )
        if host_changed:
            try:
                (ssh_ops.KNOWN_HOSTS_DIR / f"server_{server_id}.known_hosts").unlink()
            except FileNotFoundError:
                pass
            flash("地址或端口已变化，原有主机指纹已清除，请重新扫描并信任。", "warning")
        else:
            flash("服务器配置已保存", "success")
        _audit("server_update", values["name"])
        return redirect(url_for("server_detail", server_id=server_id))
    return _server_form_template(server, values, errors)


@app.post("/servers/<int:server_id>/delete")
def server_delete(server_id: int):
    server = _get_server(server_id)
    jobs = db.fetchone("SELECT COUNT(*) AS n FROM jobs WHERE server_id = ?", (server_id,))
    if jobs and jobs["n"]:
        flash("该服务器仍有关联的备份任务，请先删除或转移任务。", "error")
        return redirect(url_for("server_detail", server_id=server_id))
    db.execute("DELETE FROM servers WHERE id = ?", (server_id,))
    ssh_ops.remove_server_artifacts(server_id)
    _audit("server_delete", server["name"])
    flash(f"服务器“{server['name']}”已删除（NAS 上已有备份不会删除）", "success")
    return redirect(url_for("servers"))


@app.post("/servers/<int:server_id>/generate-key")
def server_generate_key(server_id: int):
    server = _get_server(server_id)
    try:
        key_info = ssh_ops.generate_keypair(server_id)
        now = utc_now_iso()
        db.execute(
            """UPDATE servers
               SET private_key_file = ?, public_key = ?, key_fingerprint = ?,
                   key_source = ?, key_updated_at = ?, auth_type = 'key', updated_at = ?
               WHERE id = ?""",
            (
                key_info["private_key_file"],
                key_info["public_key"],
                key_info["key_fingerprint"],
                key_info["source"],
                now,
                now,
                server_id,
            ),
        )
        _audit("key_rotate", server["name"])
        flash(
            "新密钥已生成并替换容器内旧私钥。请先把新公钥安装到服务器，"
            "再测试连接；安装前该服务器无法免密登录。",
            "warning",
        )
    except Exception as exc:
        flash(f"生成密钥失败：{exc}", "error")
    if request.form.get("next") == "keys":
        return redirect(url_for("key_management"))
    return redirect(url_for("server_detail", server_id=server_id))


@app.post("/servers/<int:server_id>/scan-hostkeys")
def server_scan_hostkeys(server_id: int):
    server = _get_server(server_id)
    try:
        result = ssh_ops.scan_host_keys(server["host"], server["port"])
    except Exception as exc:
        flash(f"扫描主机指纹失败：{exc}", "error")
        return redirect(url_for("server_detail", server_id=server_id))
    trusted = {item["fingerprint"] for item in ssh_ops.trusted_host_keys(server)}
    for item in result["keys"]:
        item["trusted"] = item["fingerprint"] in trusted
    return _render_server_detail(server, scanned_keys=result["keys"])


@app.post("/servers/<int:server_id>/trust-hostkey")
def server_trust_hostkey(server_id: int):
    server = _get_server(server_id)
    key_type = (request.form.get("key_type") or "").strip()
    key_b64 = (request.form.get("key") or "").strip()
    fingerprint = (request.form.get("fingerprint") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9@._+-]+", key_type) or not key_b64 or not fingerprint:
        flash("主机密钥参数不完整", "error")
        return redirect(url_for("server_detail", server_id=server_id))
    try:
        result = ssh_ops.scan_host_keys(server["host"], server["port"])
    except Exception as exc:
        flash(f"重新扫描主机指纹失败：{exc}", "error")
        return redirect(url_for("server_detail", server_id=server_id))
    match = next(
        (
            item
            for item in result["keys"]
            if item["type"] == key_type and item["key"] == key_b64 and item["fingerprint"] == fingerprint
        ),
        None,
    )
    if match is None:
        flash("主机返回的密钥与待信任密钥不一致，请重新扫描。若正在遭受中间人攻击，请停止操作。", "error")
        return redirect(url_for("server_detail", server_id=server_id))
    existing = [item for item in ssh_ops.trusted_host_keys(server) if item["type"] != key_type]
    existing.append(
        {
            "type": key_type,
            "key": key_b64,
            "fingerprint": fingerprint,
            "added_at": utc_now_iso(),
        }
    )
    host_keys_json = json.dumps(existing, ensure_ascii=False)
    db.execute("UPDATE servers SET host_keys = ?, updated_at = ? WHERE id = ?", (host_keys_json, utc_now_iso(), server_id))
    updated = _get_server(server_id)
    try:
        ssh_ops.write_known_hosts(updated)
    except OSError as exc:
        flash(f"写入 known_hosts 失败：{exc}", "error")
    else:
        _audit("hostkey_trust", f"{server['name']}:{key_type}")
        flash(f"已信任 {key_type} 主机密钥（{fingerprint}）", "success")
    return redirect(url_for("server_detail", server_id=server_id))


@app.post("/servers/<int:server_id>/untrust-hostkey")
def server_untrust_hostkey(server_id: int):
    server = _get_server(server_id)
    fingerprint = (request.form.get("fingerprint") or "").strip()
    remaining = [item for item in ssh_ops.trusted_host_keys(server) if item["fingerprint"] != fingerprint]
    db.execute(
        "UPDATE servers SET host_keys = ?, updated_at = ? WHERE id = ?",
        (json.dumps(remaining, ensure_ascii=False), utc_now_iso(), server_id),
    )
    updated = _get_server(server_id)
    if remaining:
        ssh_ops.write_known_hosts(updated)
    else:
        try:
            (ssh_ops.KNOWN_HOSTS_DIR / f"server_{server_id}.known_hosts").unlink()
        except FileNotFoundError:
            pass
    _audit("hostkey_untrust", server["name"])
    flash("已移除该主机密钥信任", "success")
    return redirect(url_for("server_detail", server_id=server_id))


@app.post("/servers/<int:server_id>/test")
def server_test(server_id: int):
    server = _get_server(server_id)
    try:
        result = ssh_ops.test_connection(server)
    except Exception as exc:
        flash(f"连接测试失败：{exc}", "error")
        return redirect(url_for("server_detail", server_id=server_id))
    if result["ok"]:
        detail = result["output"].replace("\n", " · ")
        flash(f"连接成功（{result['elapsed']}s）：{detail}", "success")
    else:
        flash(f"连接失败：{result['error']}", "error")
    return redirect(url_for("server_detail", server_id=server_id))


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _job_form_values() -> tuple[dict, list[str]]:
    values = {
        "name": (request.form.get("name") or "").strip(),
        "server_id": (request.form.get("server_id") or "").strip(),
        "sources": (request.form.get("sources") or "").strip(),
        "pre_command": (request.form.get("pre_command") or "").strip(),
        "local_subdir": (request.form.get("local_subdir") or "").strip(),
        "schedule_type": request.form.get("schedule_type") or "daily",
        "schedule_time": (request.form.get("schedule_time") or "03:30").strip(),
        "weekdays": request.form.getlist("weekdays"),
        "retention": (request.form.get("retention") or "7").strip(),
        "excludes": (request.form.get("excludes") or "").strip(),
        "bwlimit_kb": (request.form.get("bwlimit_kb") or "0").strip(),
        "compress": bool(request.form.get("compress")),
        "catch_up": bool(request.form.get("catch_up")),
        "enabled": bool(request.form.get("enabled")),
    }
    errors: list[str] = []
    try:
        values["name"] = validate_job_name(values["name"])
    except ValidationError as exc:
        errors.append(str(exc))
    if not values["server_id"]:
        errors.append("请选择服务器")
    else:
        try:
            server_id = int(values["server_id"])
        except (TypeError, ValueError):
            errors.append("请选择服务器")
        else:
            if db.fetchone("SELECT id FROM servers WHERE id = ?", (server_id,)) is None:
                errors.append("选择的服务器不存在")
            else:
                values["server_id"] = server_id
    try:
        values["paths"] = parse_remote_paths(values["sources"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        values["local_subdir"] = validate_local_subdir(values["local_subdir"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        (
            values["schedule_type"],
            values["schedule_time"],
            values["schedule_weekdays"],
        ) = validate_schedule(values["schedule_type"], values["schedule_time"], values["weekdays"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        values["retention"] = validate_retention(values["retention"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        values["path_excludes"] = parse_excludes(values["excludes"])
    except ValidationError as exc:
        errors.append(str(exc))
    try:
        values["bwlimit_kb"] = validate_bwlimit(values["bwlimit_kb"])
    except ValidationError as exc:
        errors.append(str(exc))
    if len(values["pre_command"]) > 8000:
        errors.append("远程预处理命令过长")
    if "\x00" in values["pre_command"]:
        errors.append("远程预处理命令不能包含空字符")
    return values, errors


def _job_storage_errors(
    local_subdir: str,
    current_job_id: int | None = None,
    current_local_subdir: str | None = None,
) -> list[str]:
    errors: list[str] = []
    duplicate = db.fetchone(
        "SELECT id, name FROM jobs WHERE local_subdir = ? AND id <> ?",
        (local_subdir, current_job_id or -1),
    )
    if duplicate is not None:
        errors.append(f"NAS 本地目录已被任务“{duplicate['name']}”使用，请换一个目录。")
    if (
        current_job_id is not None
        and current_local_subdir
        and local_subdir != current_local_subdir
    ):
        old_job = {"local_subdir": current_local_subdir}
        try:
            old_occupied = bool(
                snapshot_store.list_snapshots(old_job)
                or snapshot_store.list_partials(old_job)
            )
        except ValidationError:
            old_occupied = False
        if old_occupied:
            errors.append(
                "当前任务已有快照或未完成临时目录，不能直接修改 NAS 本地目录。"
                "请保留原目录，或先手动迁移/删除旧数据。"
            )
    if current_job_id is None or local_subdir != current_local_subdir:
        fake_job = {"local_subdir": local_subdir}
        try:
            occupied = bool(
                snapshot_store.list_snapshots(fake_job)
                or snapshot_store.list_partials(fake_job)
            )
        except ValidationError:
            occupied = False
        if occupied:
            errors.append("目标 NAS 目录里已有快照或临时目录，请换一个目录或先手动迁移旧数据。")
    return errors


def _present_job_form(job: dict | None, values: dict, errors: list[str]):
    servers_list = db.fetchall("SELECT id, name, host, port FROM servers ORDER BY id")
    return render_template(
        "job_form.html",
        job=job,
        form=values,
        errors=errors,
        servers=servers_list,
        weekday_labels=WEEKDAY_LABELS,
        backup_root=str(BACKUP_ROOT),
    )


def _default_job_values() -> dict:
    return {
        "name": "",
        "server_id": "",
        "sources": "",
        "pre_command": "",
        "local_subdir": "",
        "schedule_type": "daily",
        "schedule_time": "03:30",
        "weekdays": ["0", "2", "4"],
        "retention": "7",
        "excludes": "",
        "bwlimit_kb": "0",
        "compress": False,
        "catch_up": True,
        "enabled": True,
    }


@app.get("/jobs")
def jobs():
    rows = [
        dict(row)
        for row in db.fetchall(
            """SELECT j.*, s.name AS server_name
               FROM jobs j JOIN servers s ON s.id = j.server_id
               ORDER BY j.id DESC"""
        )
    ]
    return render_template("jobs.html", jobs=rows, next_runs=backup_scheduler.next_runs_map())


@app.route("/jobs/new", methods=["GET", "POST"])
def job_new():
    if db.fetchone("SELECT COUNT(*) AS n FROM servers")["n"] == 0:
        flash("请先添加一台服务器", "warning")
        return redirect(url_for("server_new"))
    values = _default_job_values()
    errors: list[str] = []
    if request.method == "POST":
        values, errors = _job_form_values()
        if not errors:
            errors.extend(_job_storage_errors(values["local_subdir"]))
        if errors:
            return _present_job_form(None, values, errors)
        job_id = db.execute(
            """INSERT INTO jobs
               (name, server_id, sources, pre_command, local_subdir, schedule_type,
                schedule_time, schedule_weekdays, enabled, retention, excludes,
                bwlimit_kb, compress, catch_up, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                values["name"],
                values["server_id"],
                json.dumps(values["paths"], ensure_ascii=False),
                values["pre_command"],
                values["local_subdir"],
                values["schedule_type"],
                values["schedule_time"],
                values["schedule_weekdays"],
                1 if values["enabled"] else 0,
                values["retention"],
                "\n".join(values["path_excludes"]),
                values["bwlimit_kb"],
                1 if values["compress"] else 0,
                1 if values["catch_up"] else 0,
                utc_now_iso(),
                utc_now_iso(),
            ),
        )
        backup_scheduler.sync_regular_jobs()
        _audit("job_create", values["name"])
        flash("备份任务已创建", "success")
        return redirect(url_for("job_detail", job_id=job_id))
    return _present_job_form(None, values, errors)


@app.get("/jobs/<int:job_id>")
def job_detail(job_id: int):
    job = _get_job(job_id)
    runs = [
        dict(row)
        for row in db.fetchall("SELECT * FROM runs WHERE job_id = ? ORDER BY id DESC LIMIT 50", (job_id,))
    ]
    server = _get_server(job["server_id"])
    next_run = backup_scheduler.next_run_for_job(job_id)
    sources = _parse_sources(job)
    try:
        snapshot_list = snapshot_store.list_snapshots(job)
        partial_list = snapshot_store.list_partials(job)
    except ValidationError:
        snapshot_list, partial_list = [], []
    now_local = datetime.now(APP_TIMEZONE)
    return render_template(
        "job_detail.html",
        job=job,
        server=server,
        runs=runs,
        scheduled_runs=[run for run in runs if run["status"] == "scheduled"],
        next_run=next_run,
        sources=sources,
        snapshot_count=len(snapshot_list),
        latest_snapshot=snapshot_list[0] if snapshot_list else None,
        partial_count=len(partial_list),
        backup_root=str(BACKUP_ROOT),
        schedule_text=describe_schedule(
            job["schedule_type"], job["schedule_time"], job["schedule_weekdays"]
        ),
        host_trusted=bool(ssh_ops.trusted_host_keys(server)),
        default_once_time=(now_local + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"),
        min_once_time=now_local.strftime("%Y-%m-%dT%H:%M"),
    )


@app.route("/jobs/<int:job_id>/edit", methods=["GET", "POST"])
def job_edit(job_id: int):
    job = _get_job(job_id)
    values = {
        "name": job["name"],
        "server_id": job["server_id"],
        "sources": "\n".join(_parse_sources(job)),
        "pre_command": job["pre_command"] or "",
        "local_subdir": job["local_subdir"],
        "schedule_type": job["schedule_type"],
        "schedule_time": job["schedule_time"],
        "weekdays": [day for day in (job["schedule_weekdays"] or "").split(",") if day != ""],
        "retention": str(job["retention"]),
        "excludes": job["excludes"] or "",
        "bwlimit_kb": str(job["bwlimit_kb"] or 0),
        "compress": bool(job["compress"]),
        "catch_up": bool(job["catch_up"]),
        "enabled": bool(job["enabled"]),
    }
    errors: list[str] = []
    if request.method == "POST":
        values, errors = _job_form_values()
        if not errors:
            errors.extend(
                _job_storage_errors(
                    values["local_subdir"],
                    job["id"],
                    job["local_subdir"],
                )
            )
        if errors:
            return _present_job_form(job, values, errors)
        db.execute(
            """UPDATE jobs SET name = ?, server_id = ?, sources = ?, pre_command = ?,
               local_subdir = ?, schedule_type = ?, schedule_time = ?, schedule_weekdays = ?,
               enabled = ?, retention = ?, excludes = ?, bwlimit_kb = ?, compress = ?,
               catch_up = ?, updated_at = ?
               WHERE id = ?""",
            (
                values["name"],
                values["server_id"],
                json.dumps(values["paths"], ensure_ascii=False),
                values["pre_command"],
                values["local_subdir"],
                values["schedule_type"],
                values["schedule_time"],
                values["schedule_weekdays"],
                1 if values["enabled"] else 0,
                values["retention"],
                "\n".join(values["path_excludes"]),
                values["bwlimit_kb"],
                1 if values["compress"] else 0,
                1 if values["catch_up"] else 0,
                utc_now_iso(),
                job_id,
            ),
        )
        backup_scheduler.sync_regular_jobs()
        _audit("job_update", values["name"])
        flash("备份任务已保存", "success")
        return redirect(url_for("job_detail", job_id=job_id))
    return _present_job_form(job, values, errors)


@app.post("/jobs/<int:job_id>/delete")
def job_delete(job_id: int):
    job = _get_job(job_id)
    active = db.fetchone(
        "SELECT COUNT(*) AS n FROM runs WHERE job_id = ? AND status IN ('scheduled', 'queued', 'running')",
        (job_id,),
    )
    if active and active["n"]:
        flash("该任务还有预约、排队或运行中的记录，请先取消/等待完成。", "error")
        return redirect(url_for("job_detail", job_id=job_id))
    db.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
    backup_scheduler.sync_regular_jobs()
    _audit("job_delete", job["name"])
    flash(f"任务“{job['name']}”已删除；NAS 上已生成的快照不会被删除。", "success")
    return redirect(url_for("jobs"))


@app.post("/jobs/<int:job_id>/run")
def job_run(job_id: int):
    job = _get_job(job_id)
    run_id, error = backup_scheduler.enqueue_manual(job_id)
    if error:
        flash(error, "error")
        return redirect(url_for("job_detail", job_id=job_id))
    flash(f"已开始备份任务“{job['name']}”", "success")
    return redirect(url_for("run_detail", run_id=run_id))


@app.post("/jobs/<int:job_id>/schedule-once")
def job_schedule_once(job_id: int):
    job = _get_job(job_id)
    raw = (request.form.get("run_at") or "").strip()
    try:
        when = datetime.fromisoformat(raw)
        if when.tzinfo is None:
            when = when.replace(tzinfo=APP_TIMEZONE)
        else:
            when = when.astimezone(APP_TIMEZONE)
    except ValueError:
        flash("预约时间格式不正确", "error")
        return redirect(url_for("job_detail", job_id=job_id))
    now = datetime.now(timezone.utc)
    if when <= now + timedelta(seconds=30):
        flash("预约时间必须晚于当前时间至少 30 秒", "error")
        return redirect(url_for("job_detail", job_id=job_id))
    if when > now + timedelta(days=366):
        flash("预约时间不能超过一年", "error")
        return redirect(url_for("job_detail", job_id=job_id))
    run_id = backup_scheduler.schedule_once(job_id, when)
    if run_id is None:
        flash("预约失败，任务不存在", "error")
        return redirect(url_for("job_detail", job_id=job_id))
    flash(f"已预约 {when.strftime('%Y-%m-%d %H:%M')} 执行一次备份", "success")
    return redirect(url_for("run_detail", run_id=run_id))


# ---------------------------------------------------------------------------
# Snapshots
# ---------------------------------------------------------------------------


def _snapshot_run_map(job_id: int) -> dict[str, dict]:
    rows = db.fetchall(
        """SELECT id, snapshot_path, size_bytes, status, finished_at
           FROM runs WHERE job_id = ? AND snapshot_path IS NOT NULL
           ORDER BY id DESC""",
        (job_id,),
    )
    result: dict[str, dict] = {}
    for row in rows:
        name = os.path.basename(row["snapshot_path"].rstrip("/"))
        if name and name not in result:
            result[name] = dict(row)
    return result


@app.get("/jobs/<int:job_id>/snapshots")
def job_snapshots(job_id: int):
    job = _get_job(job_id)
    run_map = _snapshot_run_map(job_id)
    try:
        items = snapshot_store.list_snapshots(job)
        partials = snapshot_store.list_partials(job)
    except ValidationError as exc:
        flash(f"无法读取快照目录：{exc}", "error")
        items, partials = [], []
    total_size = 0
    for item in items:
        run = run_map.get(item["name"])
        item["run"] = run
        if run and run["size_bytes"]:
            total_size += int(run["size_bytes"])
    return render_template(
        "snapshots.html",
        job=job,
        snapshots=items,
        partials=partials,
        total_size=total_size,
        job_dir=str(BACKUP_ROOT / job["local_subdir"]),
    )


@app.get("/jobs/<int:job_id>/snapshots/<snapshot_name>")
def snapshot_browse(job_id: int, snapshot_name: str):
    job = _get_job(job_id)
    try:
        data = snapshot_store.browse(job, snapshot_name, request.args.get("path"))
    except ValidationError:
        abort(404)
    return render_template(
        "snapshot_browse.html",
        job=job,
        snapshot_name=snapshot_name,
        data=data,
        snapshot_path=str(data["snapshot"]),
    )


@app.get("/jobs/<int:job_id>/snapshots/<snapshot_name>/download")
def snapshot_download(job_id: int, snapshot_name: str):
    job = _get_job(job_id)
    try:
        target = snapshot_store.resolve_file(job, snapshot_name, request.args.get("path"))
    except ValidationError:
        abort(404)
    if target is None:
        abort(404)
    safe_name = "".join(
        ch for ch in target.name if ord(ch) >= 32 and ch not in ("/", "\\")
    ).strip()
    safe_name = (safe_name or "download")[:180]
    response = send_file(
        target,
        as_attachment=True,
        download_name=safe_name,
        mimetype="application/octet-stream",
        conditional=True,
        max_age=0,
    )
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.post("/jobs/<int:job_id>/snapshots/<snapshot_name>/delete")
def snapshot_delete(job_id: int, snapshot_name: str):
    job = _get_job(job_id)
    active = db.fetchone(
        "SELECT id FROM runs WHERE job_id = ? AND status IN ('queued', 'running') LIMIT 1",
        (job_id,),
    )
    if active:
        flash("该任务有备份正在运行，暂时不能删除快照。", "error")
        return redirect(url_for("job_snapshots", job_id=job_id))
    try:
        snapshot_store.delete_snapshot(job, snapshot_name)
        _audit("snapshot_delete", f"{job['name']}/{snapshot_name}")
        flash(f"快照 {snapshot_name} 已删除；其他快照中的硬链接文件仍然可用。", "success")
    except ValidationError as exc:
        flash(str(exc), "error")
    except OSError as exc:
        flash(f"删除快照失败：{exc}", "error")
    return redirect(url_for("job_snapshots", job_id=job_id))


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------


@app.get("/runs")
def runs():
    rows = [
        dict(row)
        for row in db.fetchall(
            """SELECT r.*, j.name AS current_job_name
               FROM runs r LEFT JOIN jobs j ON j.id = r.job_id
               ORDER BY r.id DESC LIMIT 200"""
        )
    ]
    return render_template("runs.html", runs=rows)


@app.get("/runs/<int:run_id>")
def run_detail(run_id: int):
    run = _get_run(run_id)
    job = None
    server = None
    if run["job_id"] is not None:
        job_row = db.fetchone("SELECT * FROM jobs WHERE id = ?", (run["job_id"],))
        if job_row:
            job = dict(job_row)
            server_row = db.fetchone("SELECT * FROM servers WHERE id = ?", (job["server_id"],))
            if server_row:
                server = dict(server_row)
    snapshot_name = os.path.basename(run["snapshot_path"].rstrip("/")) if run["snapshot_path"] else None
    snapshot_exists = False
    if job and snapshot_name:
        try:
            snapshot_store.get_snapshot(job, snapshot_name)
        except ValidationError:
            snapshot_exists = False
        else:
            snapshot_exists = True
    return render_template(
        "run_detail.html",
        run=run,
        job=job,
        server=server,
        snapshot_name=snapshot_name,
        snapshot_exists=snapshot_exists,
        log_text=_log_tail(run),
        auto_refresh=run["status"] in {"queued", "running"},
    )


@app.get("/runs/<int:run_id>/log")
def run_log(run_id: int):
    _get_run(run_id)
    path = LOG_DIR / f"run_{run_id}.log"
    if not path.is_file():
        return Response("暂无日志\n", mimetype="text/plain; charset=utf-8")
    data = path.read_bytes()
    response = Response(data, mimetype="text/plain; charset=utf-8")
    response.headers["Content-Disposition"] = f'attachment; filename="backup-run-{run_id}.log"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/runs/<int:run_id>/cancel")
def run_cancel(run_id: int):
    run = _get_run(run_id)
    if backup_scheduler.cancel_scheduled_run(run_id):
        flash("预约已取消", "success")
    else:
        flash("只有尚未执行的预约才能取消", "error")
    return redirect(url_for("run_detail", run_id=run_id))


# ---------------------------------------------------------------------------
# Settings and maintenance
# ---------------------------------------------------------------------------


@app.get("/settings")
def settings():
    try:
        usage = shutil.disk_usage(BACKUP_ROOT)
        disk = {"free": usage.free, "total": usage.total}
    except OSError:
        disk = None
    return render_template(
        "settings.html",
        notification_config=notifications.config(),
        log_days=maintenance.log_retention_days(),
        partial_days=maintenance.partial_retention_days(),
        disk=disk,
        backup_root=str(BACKUP_ROOT),
        data_dir=str(DATA_DIR),
        key_dir=str(ssh_ops.KEY_DIR),
        app_version=APP_VERSION,
    )


@app.post("/settings/password")
def settings_password():
    current = request.form.get("current_password") or ""
    new_password = request.form.get("new_password") or ""
    confirm = request.form.get("confirm_password") or ""
    user = db.fetchone("SELECT * FROM users WHERE id = ?", (g.user["id"],))
    if user is None or not verify_password(user["password_hash"], current):
        flash("当前密码不正确", "error")
    elif len(new_password) < 10:
        flash("新密码至少需要 10 个字符", "error")
    elif new_password != confirm:
        flash("两次输入的新密码不一致", "error")
    elif new_password == current:
        flash("新密码不能与当前密码相同", "error")
    else:
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(new_password), user["id"]),
        )
        _audit("password_change")
        flash("管理员密码已更新", "success")
    return redirect(url_for("settings"))


@app.post("/settings/notifications")
def settings_notifications():
    errors: list[str] = []
    webhook = (request.form.get("webhook_url") or "").strip()
    console_url = (request.form.get("console_url") or "").strip()
    clear_webhook = bool(request.form.get("clear_webhook"))
    try:
        if webhook and not clear_webhook:
            webhook = validate_http_url(webhook, "通知地址")
        console_url = validate_http_url(console_url, "控制台地址") if console_url else ""
    except ValidationError as exc:
        errors.append(str(exc))
    if errors:
        for error in errors:
            flash(error, "error")
        return redirect(url_for("settings"))

    if clear_webhook:
        db.delete_setting("notify_webhook_url_enc")
    elif webhook:
        db.set_setting("notify_webhook_url_enc", encrypt_secret(webhook))
    for key, form_name in (
        ("notify_on_failure", "notify_on_failure"),
        ("notify_on_success", "notify_on_success"),
        ("notify_on_recovery", "notify_on_recovery"),
    ):
        db.set_setting(key, "1" if request.form.get(form_name) else "0")
    if console_url:
        db.set_setting("console_url", console_url.rstrip("/"))
    else:
        db.delete_setting("console_url")
    _audit("notifications_update", "cleared" if clear_webhook else "saved")
    flash("通知设置已保存", "success")
    return redirect(url_for("settings"))


@app.post("/settings/notifications/test")
def settings_notifications_test():
    ok, detail = notifications.send_test()
    if ok:
        flash(f"测试通知已发送：{detail}", "success")
    else:
        flash(f"测试通知失败：{detail}", "error")
    return redirect(url_for("settings"))


@app.post("/settings/maintenance")
def settings_maintenance():
    try:
        log_days = validate_days(request.form.get("log_days"), "日志保留天数", 1, 3650)
        partial_days = validate_days(request.form.get("partial_days"), "临时目录保留天数", 1, 365)
    except ValidationError as exc:
        flash(str(exc), "error")
        return redirect(url_for("settings"))
    db.set_setting("log_retention_days", str(log_days))
    db.set_setting("partial_retention_days", str(partial_days))
    if request.form.get("cleanup") == "1":
        summary = maintenance.cleanup_all()
        _audit(
            "maintenance_cleanup",
            f"logs={summary['logs_removed']} partials={summary['partials_removed']}",
        )
        flash(
            f"清理完成：日志 {summary['logs_removed']} 个，临时目录 "
            f"{summary['partials_removed']} 个；失败 {summary['logs_failed'] + summary['partials_failed']} 项。",
            "success",
        )
    else:
        _audit("maintenance_update")
        flash("维护设置已保存", "success")
    return redirect(url_for("settings"))


# ---------------------------------------------------------------------------
# Errors and health
# ---------------------------------------------------------------------------


@app.get("/healthz")
def healthz():
    try:
        db.fetchone("SELECT 1 AS ok")
        healthy = True
    except Exception:
        healthy = False
    return jsonify(
        {
            "status": "ok" if healthy else "error",
            "time": utc_now_iso(),
            "version": APP_VERSION,
        }
    ), (200 if healthy else 503)


@app.errorhandler(HTTPException)
def handle_http_error(exc: HTTPException):
    message = exc.description or exc.name
    if exc.code == 400 and "安全校验" in str(message):
        message = "页面安全令牌已过期，请刷新后重试。"
    return (
        render_template("error.html", code=exc.code, message=message),
        exc.code,
    )


@app.errorhandler(Exception)
def handle_unexpected_error(exc: Exception):
    logger.exception("Unhandled error on %s", request.path)
    return render_template("error.html", code=500, message="服务器内部错误，请查看容器日志。"), 500


if __name__ == "__main__":
    from waitress import serve

    bind_host = os.environ.get("APP_BIND_HOST", "127.0.0.1")
    logger.info("Listening on http://%s:%s", bind_host, APP_PORT)
    serve(app, host=bind_host, port=APP_PORT, threads=8, channel_timeout=120)
