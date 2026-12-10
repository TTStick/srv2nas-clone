from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Mapping

from config import (
    HOME_DIR,
    KEY_DIR,
    KNOWN_HOSTS_DIR,
    MAX_PRIVATE_KEY_BYTES,
    TMP_DIR,
)
from security import decrypt_secret
from utils import ValidationError, shell_quote


class SSHError(RuntimeError):
    pass


LogCallback = Callable[[str], None]
MAX_REMOTE_OUTPUT = 1024 * 1024


def _tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise SSHError(f"容器内缺少工具：{name}")
    return path


def ensure_ssh_tools() -> None:
    missing = [name for name in ("ssh", "ssh-keygen", "ssh-keyscan", "rsync") if not shutil.which(name)]
    if missing:
        raise SSHError("容器内缺少 SSH 工具：" + ", ".join(missing))


def _value(server: Mapping, key: str, default=None):
    try:
        value = server[key]
    except (KeyError, IndexError):
        return default
    return default if value is None else value


def target_for(server: Mapping) -> str:
    host = str(_value(server, "host", "")).strip()
    username = str(_value(server, "username", "")).strip()
    if not host or not username:
        raise ValidationError("服务器地址或用户名为空")
    host_part = host
    if ":" in host and not host.startswith("["):
        host_part = f"[{host}]"
    return f"{username}@{host_part}"


def host_token(host: str, port: int) -> str:
    if int(port) == 22:
        return host
    return f"[{host}]:{int(port)}"


def trusted_host_keys(server: Mapping) -> list[dict]:
    raw = _value(server, "host_keys", "[]") or "[]"
    try:
        keys = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(keys, list):
        return []
    clean = []
    for item in keys:
        if not isinstance(item, dict):
            continue
        key_type = str(item.get("type", ""))
        key = str(item.get("key", ""))
        fingerprint = str(item.get("fingerprint", ""))
        if key_type and key and fingerprint:
            clean.append(
                {
                    "type": key_type,
                    "key": key,
                    "fingerprint": fingerprint,
                    "added_at": item.get("added_at"),
                }
            )
    return clean


def _known_hosts_path(server: Mapping) -> Path:
    return KNOWN_HOSTS_DIR / f"server_{int(_value(server, 'id'))}.known_hosts"


def _private_key_path(server: Mapping) -> Path | None:
    name = _value(server, "private_key_file")
    if not name:
        return None
    safe_name = Path(str(name)).name
    path = KEY_DIR / safe_name
    # Always resolve inside the container-managed key directory. Never accept
    # a host path, a traversal component, or a symlink planted in the volume.
    try:
        if path.resolve().parent != KEY_DIR.resolve():
            return None
    except OSError:
        return None
    if path.is_symlink() or not path.is_file():
        return None
    return path


def has_private_key(server: Mapping) -> bool:
    return _private_key_path(server) is not None


def key_file_info(server: Mapping) -> dict:
    path = _private_key_path(server)
    if path is None:
        return {"present": False, "path": None, "mode": None, "private": False}
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return {"present": False, "path": None, "mode": None, "private": False}
    return {
        "present": True,
        "path": str(path),
        "mode": f"{mode:04o}",
        "private": mode & 0o077 == 0,
    }


def write_known_hosts(server: Mapping) -> Path:
    keys = trusted_host_keys(server)
    host = str(_value(server, "host")).strip()
    port = int(_value(server, "port", 22))
    token = host_token(host, port)
    path = _known_hosts_path(server)
    tmp = path.with_suffix(".tmp")
    lines = [f"{token} {item['type']} {item['key']}\n" for item in keys]
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.writelines(lines)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


def _wrapper_path(server: Mapping) -> Path:
    return TMP_DIR / f"ssh_server_{int(_value(server, 'id'))}.sh"


def build_ssh_wrapper(server: Mapping) -> Path:
    ensure_ssh_tools()
    auth_type = str(_value(server, "auth_type", "key"))
    if auth_type not in {"key", "password"}:
        raise SSHError("未知的 SSH 认证方式")
    if not trusted_host_keys(server):
        raise SSHError("尚未信任服务器主机指纹，请先扫描并确认指纹")
    known_hosts = write_known_hosts(server)
    port = int(_value(server, "port", 22))

    options = [
        "-F", "/dev/null",
        "-o", "ConnectTimeout=15",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=6",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "UpdateHostKeys=no",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "RequestTTY=no",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "LogLevel=ERROR",
        "-p", str(port),
    ]

    if auth_type == "key":
        key_path = _private_key_path(server)
        if key_path is None:
            raise SSHError("尚未配置 SSH 私钥")
        options += [
            "-o", "BatchMode=yes",
            "-o", "PreferredAuthentications=publickey",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none",
            "-o", f"IdentityFile={key_path}",
        ]
        launcher = shlex.quote(_tool("ssh"))
    else:
        if not _value(server, "password_enc"):
            raise SSHError("尚未配置 SSH 密码")
        options += [
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "NumberOfPasswordPrompts=1",
        ]
        launcher = f"{shlex.quote(_tool('sshpass'))} -e {shlex.quote(_tool('ssh'))}"

    quoted_options = " ".join(shell_quote(part) for part in options)
    content = (
        "#!/bin/sh\n"
        "# Generated by NAS 备份管家. Do not edit.\n"
        f"exec {launcher} {quoted_options} \"$@\"\n"
    )
    path = _wrapper_path(server)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(path, 0o700)
    return path


def _ssh_env(server: Mapping) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(HOME_DIR)
    env["LANG"] = "C.UTF-8"
    # Never inherit a host/SSH-agent socket. Keys are only the files under
    # DATA_DIR/keys; the wrapper also sets IdentityAgent=none.
    for name in ("SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS"):
        env.pop(name, None)
    if str(_value(server, "auth_type", "key")) == "password":
        password = decrypt_secret(_value(server, "password_enc"))
        if password is None:
            raise SSHError("无法解密保存的 SSH 密码")
        env["SSHPASS"] = password
    else:
        env.pop("SSHPASS", None)
    return env


def _ssh_args(server: Mapping, command: str | None = None) -> list[str]:
    wrapper = build_ssh_wrapper(server)
    args = [str(wrapper), "-T", target_for(server)]
    if command is not None:
        args.append(command)
    return args


def run_remote(server: Mapping, command: str, timeout: int | None = 120) -> subprocess.CompletedProcess:
    """Run a short fixed remote command with bounded output and timeout."""
    args = _ssh_args(server, command)
    process = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        bufsize=1,
        env=_ssh_env(server),
        start_new_session=True,
    )
    if process.stdout is None:
        _kill_process_group(process)
        raise SSHError("无法读取 SSH 命令输出")
    timed_out = threading.Event()

    def kill_for_timeout() -> None:
        timed_out.set()
        _kill_process_group(process)

    timer = None
    if timeout is not None:
        timer = threading.Timer(timeout, kill_for_timeout)
        timer.daemon = True
        timer.start()
    chunks: list[str] = []
    total = 0
    truncated = False
    try:
        while True:
            chunk = process.stdout.readline(8192)
            if not chunk:
                break
            total += len(chunk.encode("utf-8", errors="replace"))
            chunks.append(chunk)
            if total > MAX_REMOTE_OUTPUT:
                truncated = True
                _kill_process_group(process)
                break
        process.wait()
    finally:
        if timer is not None:
            timer.cancel()
        if process.poll() is None:
            _kill_process_group(process)
        process.stdout.close()

    output = "".join(chunks)
    if timed_out.is_set():
        output += "\n[SSH 命令执行超时]"
        return subprocess.CompletedProcess(args, 124, output)
    if truncated:
        output += "\n[SSH 输出超过 1MB，已终止]"
        return subprocess.CompletedProcess(args, 125, output)
    return subprocess.CompletedProcess(args, process.returncode, output)


def test_connection(server: Mapping) -> dict:
    started = time.monotonic()
    command = (
        "printf 'VAULT_PULL_OK\\n'; "
        "printf 'OS='; uname -s 2>/dev/null || echo unknown; "
        "printf 'USER='; id -un 2>/dev/null || echo unknown; "
        "if command -v rsync >/dev/null 2>&1; then echo 'RSYNC=ok'; else echo 'RSYNC=missing'; fi"
    )
    try:
        result = run_remote(server, command, timeout=30)
    except subprocess.TimeoutExpired:
        return {"ok": False, "output": "", "error": "连接超时", "elapsed": round(time.monotonic() - started, 1)}
    output = (result.stdout or "").strip()
    ok = result.returncode == 0 and "VAULT_PULL_OK" in output
    error = ""
    if not ok:
        error = output or f"SSH 返回码 {result.returncode}"
        if result.returncode == 124:
            error = "连接或远端命令超时，请检查网络和防火墙"
        elif result.returncode == 125:
            error = "远端返回的数据异常过多，已终止"
        elif "Host key verification failed" in output:
            error = "主机指纹校验失败，服务器主机密钥可能已变化"
        elif "Permission denied" in output:
            error = "认证失败，请检查用户名、私钥或密码"
        elif "Connection refused" in output:
            error = "连接被拒绝，请检查地址和端口"
        elif "timed out" in output.lower():
            error = "连接超时，请检查网络和防火墙"
    return {
        "ok": ok,
        "output": output,
        "error": error,
        "elapsed": round(time.monotonic() - started, 1),
    }


def remote_rsync_version(server: Mapping) -> tuple[str, tuple[int, int] | None]:
    result = run_remote(server, "rsync --version 2>/dev/null | head -n 1", timeout=30)
    line = (result.stdout or "").strip().splitlines()
    raw = line[0].strip() if line else ""
    if result.returncode != 0 or not raw:
        raise SSHError("无法读取服务器上的 rsync 版本")
    match = re.search(r"rsync\s+version\s+(\d+)\.(\d+)", raw, re.IGNORECASE)
    version = (int(match.group(1)), int(match.group(2))) if match else None
    return raw, version


def remote_path_kind(server: Mapping, path: str) -> str:
    quoted = shell_quote(path)
    command = (
        f"if [ -d {quoted} ]; then printf 'dir'; "
        f"elif [ -f {quoted} ]; then printf 'file'; "
        f"elif [ -e {quoted} ]; then printf 'other'; "
        "else printf 'missing'; fi"
    )
    result = run_remote(server, command, timeout=30)
    kind = (result.stdout or "").strip()
    if result.returncode != 0 or kind not in {"dir", "file", "other", "missing"}:
        raise SSHError(f"检查远程路径失败：{path}\n{(result.stdout or '').strip()}")
    return kind


def _fingerprint(key_b64: str) -> str:
    raw = base64.b64decode(key_b64.encode("ascii"), validate=True)
    digest = hashlib.sha256(raw).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def scan_host_keys(host: str, port: int) -> dict:
    ensure_ssh_tools()
    try:
        result = subprocess.run(
            [_tool("ssh-keyscan"), "-T", "8", "-p", str(int(port)), host],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=20,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SSHError("扫描主机指纹超时") from exc

    keys: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line in (result.stdout or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        key_type, key_b64 = parts[1], parts[2]
        if not re.fullmatch(r"[A-Za-z0-9@._+-]+", key_type):
            continue
        if (key_type, key_b64) in seen:
            continue
        try:
            fingerprint = _fingerprint(key_b64)
        except (ValueError, TypeError, binascii.Error):
            continue
        seen.add((key_type, key_b64))
        keys.append({"type": key_type, "key": key_b64, "fingerprint": fingerprint})

    if not keys:
        detail = (result.stderr or result.stdout or "").strip()
        raise SSHError("未获取到服务器主机密钥" + (f"：{detail[:300]}" if detail else ""))

    def rank(item: dict) -> tuple[int, str]:
        order = {
            "ssh-ed25519": 0,
            "ecdsa-sha2-nistp256": 1,
            "ecdsa-sha2-nistp384": 2,
            "ecdsa-sha2-nistp521": 3,
            "ssh-rsa": 4,
        }
        return order.get(item["type"], 10), item["type"]

    keys.sort(key=rank)
    return {"keys": keys, "raw_output": (result.stdout or "").strip()}


def generate_keypair(server_id: int) -> dict:
    ensure_ssh_tools()
    path = KEY_DIR / f"server_{int(server_id)}_ed25519"
    pub_path = path.with_suffix(".pub")
    for existing in (path, pub_path):
        try:
            existing.unlink()
        except FileNotFoundError:
            pass
    result = subprocess.run(
        [
            _tool("ssh-keygen"),
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            f"nas-pull-backup-server-{server_id}",
            "-f",
            str(path),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise SSHError("生成 SSH 密钥失败：" + (result.stdout or "").strip())
    os.chmod(path, 0o600)
    public_key = pub_path.read_text(encoding="utf-8").strip()
    return {
        "private_key_file": path.name,
        "public_key": public_key,
        "key_fingerprint": public_key_fingerprint(public_key),
        "source": "generated",
    }


def public_key_fingerprint(public_key: str) -> str:
    parts = public_key.strip().split()
    if len(parts) < 2:
        return ""
    try:
        return _fingerprint(parts[1])
    except (ValueError, TypeError):
        return ""


def save_private_key(server_id: int, content: str) -> dict:
    ensure_ssh_tools()
    data = (content or "").replace("\r\n", "\n").strip()
    if not data:
        raise ValidationError("私钥内容为空")
    if len(data.encode("utf-8")) > MAX_PRIVATE_KEY_BYTES:
        raise ValidationError("私钥文件过大")
    if not re.search(
        r"-----BEGIN (?:OPENSSH |RSA |EC |)PRIVATE KEY-----",
        data,
    ):
        raise ValidationError("不是有效的 OpenSSH / RSA / EC 私钥")
    path = KEY_DIR / f"server_{int(server_id)}_imported"
    temporary = KEY_DIR / f".server_{int(server_id)}_imported.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(data + "\n")
    os.chmod(temporary, 0o600)

    result = subprocess.run(
        [_tool("ssh-keygen"), "-y", "-P", "", "-f", str(temporary)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=15,
        check=False,
    )
    if result.returncode != 0:
        temporary.unlink(missing_ok=True)
        detail = (result.stderr or result.stdout or "").strip()
        if "passphrase" in detail.lower() or "incorrect" in detail.lower():
            raise ValidationError("该私钥带口令，暂不支持。请使用密码登录或生成新密钥。")
        raise ValidationError("私钥校验失败：" + detail[:300])
    os.replace(temporary, path)
    os.chmod(path, 0o600)
    public_key = result.stdout.strip().splitlines()[0]
    pub_path = path.with_suffix(".pub")
    pub_path.write_text(public_key + "\n", encoding="utf-8")
    os.chmod(pub_path, 0o600)
    return {
        "private_key_file": path.name,
        "public_key": public_key,
        "key_fingerprint": public_key_fingerprint(public_key),
        "source": "imported",
    }


def rsync_pull(
    server: Mapping,
    remote_path: str,
    destination: Path,
    link_dest: Path | None,
    is_dir: bool,
    log: LogCallback,
    excludes: list[str] | None = None,
    bwlimit_kb: int = 0,
    compress: bool = False,
) -> int:
    ensure_ssh_tools()
    wrapper = build_ssh_wrapper(server)
    destination.mkdir(parents=True, exist_ok=True)
    target = target_for(server)
    remote = f"{target}:{remote_path}"
    if is_dir:
        remote = remote.rstrip("/") + "/"

    args = [
        _tool("rsync"),
        "-rlt",
        "-s",
        "--numeric-ids",
        "--no-owner",
        "--no-group",
        "--no-perms",
        "--chmod=Du=rwx,Dgo=,Fu=rw,Fgo=",
        "--safe-links",
        "--timeout=600",
        "--stats",
        "--human-readable",
        "--partial-dir=.rsync-partial",
        "-e",
        str(wrapper),
    ]
    if compress:
        args.append("-z")
    if bwlimit_kb:
        args.append(f"--bwlimit={int(bwlimit_kb)}")
    for pattern in excludes or []:
        args.append(f"--exclude={pattern}")
    if link_dest and link_dest.is_dir():
        args.append(f"--link-dest={link_dest}")
    args.extend(["--", remote, str(destination)])
    extras = []
    if excludes:
        extras.append(f"{len(excludes)} 条排除规则")
    if bwlimit_kb:
        extras.append(f"限速 {bwlimit_kb} KB/s")
    if compress:
        extras.append("压缩传输")
    suffix = f"（{'，'.join(extras)}）" if extras else ""
    log(f"开始拉取 {remote_path}{suffix}")
    env = _ssh_env(server)
    process = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        bufsize=1,
        env=env,
    )
    if process.stdout is None:
        process.kill()
        raise SSHError("无法读取 rsync 输出")
    while True:
        line = process.stdout.readline(8192)
        if not line:
            break
        line = line.rstrip()
        if line:
            log(line)
    returncode = process.wait()
    if returncode == 0:
        log(f"拉取完成 {remote_path}")
    else:
        log(f"rsync 退出码 {returncode}（{remote_path}）")
    return returncode


def _kill_process_group(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            process.kill()
        except OSError:
            pass


def run_pre_command(server: Mapping, command: str, log: LogCallback, timeout: int = 6 * 3600) -> None:
    log("执行远程预处理命令")
    args = _ssh_args(server, command)
    process = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        bufsize=1,
        env=_ssh_env(server),
        start_new_session=True,
    )
    if process.stdout is None:
        _kill_process_group(process)
        raise SSHError("无法读取预处理命令输出")
    timed_out = threading.Event()
    truncated = threading.Event()

    def kill_for_timeout() -> None:
        timed_out.set()
        _kill_process_group(process)

    timer = threading.Timer(timeout, kill_for_timeout)
    timer.daemon = True
    timer.start()
    total = 0
    buffered: list[str] = []
    buffered_bytes = 0

    def flush_output() -> None:
        nonlocal buffered, buffered_bytes
        if buffered:
            log("  " + "".join(buffered).rstrip("\n"))
            buffered = []
            buffered_bytes = 0

    try:
        while True:
            chunk = process.stdout.readline(8192)
            if not chunk:
                break
            size = len(chunk.encode("utf-8", errors="replace"))
            total += size
            if total > 5 * 1024 * 1024:
                flush_output()
                truncated.set()
                _kill_process_group(process)
                break
            buffered.append(chunk)
            buffered_bytes += size
            if buffered_bytes >= 4096:
                flush_output()
        flush_output()
        process.wait()
    finally:
        timer.cancel()
        if process.poll() is None:
            _kill_process_group(process)
        process.stdout.close()

    if timed_out.is_set():
        raise SSHError("远程预处理命令执行超时")
    if truncated.is_set():
        raise SSHError("远程预处理命令输出超过 5MB，已终止")
    if process.returncode != 0:
        raise SSHError(f"远程预处理命令失败，退出码 {process.returncode}")


def remove_server_artifacts(server_id: int) -> None:
    server_id = int(server_id)
    for path in (
        _wrapper_path({"id": server_id}),
        KNOWN_HOSTS_DIR / f"server_{server_id}.known_hosts",
    ):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    for pattern in (f"server_{server_id}_*",):
        for path in KEY_DIR.glob(pattern):
            if path.is_file():
                path.unlink(missing_ok=True)


