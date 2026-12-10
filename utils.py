from __future__ import annotations

import re
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Iterable

from config import APP_TIMEZONE, MAX_REMOTE_PATHS


SNAPSHOT_RE = re.compile(r"^\d{8}-\d{6}(?:-r\d+)?$")


class ValidationError(ValueError):
    pass


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")


def to_utc_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=APP_TIMEZONE)
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def local_datetime(value: str | datetime | None) -> datetime | None:
    if isinstance(value, str):
        value = parse_iso(value)
    if value is None:
        return None
    return value.astimezone(APP_TIMEZONE)


def format_local(value: str | datetime | None, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    local = local_datetime(value)
    return local.strftime(fmt) if local else "—"


def human_size(num: int | float | None) -> str:
    if num is None:
        return "—"
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def _reject_control(value: str, label: str) -> None:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError(f"{label}不能包含控制字符")


def validate_server_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise ValidationError("服务器名称不能为空")
    if len(name) > 80:
        raise ValidationError("服务器名称不能超过 80 个字符")
    _reject_control(name, "服务器名称")
    return name


def validate_host(host: str) -> str:
    import ipaddress

    host = (host or "").strip()
    if not host:
        raise ValidationError("服务器地址不能为空")
    if len(host) > 255:
        raise ValidationError("服务器地址过长")
    if host.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise ValidationError("服务器地址格式不正确")
    if any(ch in host for ch in ("/", "@", "\x00", "*", "?", ",", "#", "[", "]")):
        raise ValidationError("服务器地址格式不正确；IPv6 请不要加方括号")
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValidationError("IPv6 地址格式不正确") from exc
        return host
    if not re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,253}[A-Za-z0-9_])?", host):
        raise ValidationError("服务器地址格式不正确")
    return host


def validate_port(port: str | int) -> int:
    try:
        value = int(port)
    except (TypeError, ValueError) as exc:
        raise ValidationError("SSH 端口必须是数字") from exc
    if not 1 <= value <= 65535:
        raise ValidationError("SSH 端口必须在 1-65535 之间")
    return value


def validate_username(username: str) -> str:
    username = (username or "").strip()
    # Must not start with "-" or the resulting user@host argument could be
    # parsed as an SSH option.
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", username):
        raise ValidationError("SSH 用户名必须以字母、数字或下划线开头，且只能包含字母、数字、点、下划线和短横线")
    return username


def validate_job_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise ValidationError("备份任务名称不能为空")
    if len(name) > 80:
        raise ValidationError("备份任务名称不能超过 80 个字符")
    _reject_control(name, "备份任务名称")
    return name


def validate_local_subdir(value: str) -> str:
    value = (value or "").strip()
    if value.startswith("/"):
        raise ValidationError("NAS 本地目录必须是相对路径，不能以 / 开头")
    value = value.rstrip("/")
    if not value:
        raise ValidationError("NAS 本地目录不能为空")
    if len(value) > 200:
        raise ValidationError("NAS 本地目录过长")
    if not re.fullmatch(r"[\w.\-/]+", value, flags=re.UNICODE):
        raise ValidationError("NAS 本地目录只能包含文字、字母、数字、点、下划线和短横线")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValidationError("NAS 本地目录必须是安全的相对路径")
    return str(path)


def validate_remote_path(path: str) -> str:
    path = (path or "").strip()
    if not path:
        raise ValidationError("远程目录不能为空")
    if len(path) > 4096:
        raise ValidationError("远程路径过长")
    if any(ord(ch) < 32 for ch in path):
        raise ValidationError("远程路径不能包含换行或控制字符")
    if not path.startswith("/"):
        raise ValidationError(f"远程路径必须是绝对路径：{path}")
    if path == "/":
        raise ValidationError("不允许直接备份整个根目录 /，请填写具体目录")
    return path.rstrip("/") or "/"


def parse_remote_paths(value: str) -> list[str]:
    paths: list[str] = []
    for line in (value or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        path = validate_remote_path(line)
        if path not in paths:
            paths.append(path)
    if not paths:
        raise ValidationError("至少填写一个远程目录")
    if len(paths) > MAX_REMOTE_PATHS:
        raise ValidationError(f"每个任务最多 {MAX_REMOTE_PATHS} 个远程目录")
    return paths


def source_label(remote_path: str, used: set[str]) -> str:
    """Return a safe, unique directory label for a remote source."""
    name = PurePosixPath(remote_path).name or "root"
    label = re.sub(r"[^\w.\-]", "_", name, flags=re.UNICODE).strip("._")
    if not label:
        label = "source"
    if label in used:
        index = 2
        while f"{label}-{index}" in used:
            index += 1
        label = f"{label}-{index}"
    used.add(label)
    return label


def parse_excludes(value: str) -> list[str]:
    patterns: list[str] = []
    for raw in (value or "").splitlines():
        pattern = raw.rstrip()
        if not pattern.strip():
            continue
        if len(pattern) > 500:
            raise ValidationError("单条排除规则不能超过 500 个字符")
        if "\x00" in pattern:
            raise ValidationError("排除规则不能包含空字符")
        patterns.append(pattern)
    if len(patterns) > 100:
        raise ValidationError("每个任务最多 100 条排除规则")
    return patterns


def validate_bwlimit(value: str | int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("限速值必须是数字（KB/s）") from exc
    if not 0 <= number <= 1_048_576:
        raise ValidationError("限速值必须在 0-1048576 KB/s 之间，0 表示不限速")
    return number


def previous_schedule_time(schedule_type: str, schedule_time: str, weekdays: str, now: datetime) -> datetime:
    hour, minute = (int(part) for part in schedule_time.split(":"))
    if now.tzinfo is None:
        now = now.replace(tzinfo=APP_TIMEZONE)
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if schedule_type == "daily":
        if candidate > now:
            candidate -= timedelta(days=1)
        return candidate
    selected = {int(day) for day in weekdays.split(",") if day != ""}
    for _ in range(8):
        if candidate <= now and candidate.weekday() in selected:
            return candidate
        candidate -= timedelta(days=1)
    return candidate


def validate_http_url(value: str, label: str = "URL") -> str:
    from urllib.parse import urlsplit

    value = (value or "").strip()
    if not value:
        return ""
    if len(value) > 2048 or any(ord(ch) < 32 for ch in value):
        raise ValidationError(f"{label}格式不正确")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValidationError(f"{label}必须是 http:// 或 https:// 地址")
    return value


def validate_days(value: str | int, label: str, minimum: int = 1, maximum: int = 3650) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{label}必须是数字") from exc
    if not minimum <= number <= maximum:
        raise ValidationError(f"{label}必须在 {minimum}-{maximum} 之间")
    return number


def validate_retention(value: str | int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("保留份数必须是数字") from exc
    if not 1 <= number <= 365:
        raise ValidationError("保留份数必须在 1-365 之间")
    return number


def validate_schedule(schedule_type: str, time_value: str, weekdays: Iterable[str]) -> tuple[str, str, str]:
    if schedule_type not in {"daily", "weekly"}:
        raise ValidationError("不支持的定时间隔")
    match = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", (time_value or "").strip())
    if not match:
        raise ValidationError("备份时间格式应为 HH:MM")
    time_value = match.group(0)
    selected: list[int] = []
    if schedule_type == "weekly":
        for raw in weekdays:
            try:
                day = int(raw)
            except (TypeError, ValueError) as exc:
                raise ValidationError("星期格式不正确") from exc
            if not 0 <= day <= 6:
                raise ValidationError("星期格式不正确")
            if day not in selected:
                selected.append(day)
        if not selected:
            raise ValidationError("每周备份至少选择一天")
        selected.sort()
    return schedule_type, time_value, ",".join(str(day) for day in selected)


def cron_for_schedule(schedule_type: str, schedule_time: str, weekdays: str):
    hour, minute = (int(part) for part in schedule_time.split(":"))
    if schedule_type == "daily":
        return {"hour": hour, "minute": minute}
    names = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    days = [names[int(day)] for day in weekdays.split(",") if day != ""]
    return {"day_of_week": ",".join(days), "hour": hour, "minute": minute}


def describe_schedule(schedule_type: str, schedule_time: str, weekdays: str) -> str:
    if schedule_type == "daily":
        return f"每天 {schedule_time}"
    names = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]
    labels = [names[int(day)] for day in weekdays.split(",") if day != ""]
    return f"每{'、'.join(labels)} {schedule_time}"


def shell_quote(value: str) -> str:
    return shlex.quote(value)


def ensure_within(root: Path, child: Path) -> Path:
    root_real = root.resolve()
    child_real = child.resolve()
    if root_real != child_real and root_real not in child_real.parents:
        raise ValidationError("目标路径超出备份根目录")
    return child_real
