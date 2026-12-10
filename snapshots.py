from __future__ import annotations

import os
import shutil
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Mapping

from config import APP_TIMEZONE, BACKUP_ROOT
from utils import SNAPSHOT_RE, ValidationError, ensure_within

MAX_BROWSE_ENTRIES = 5000


def _job_dir(job: Mapping) -> Path:
    return ensure_within(BACKUP_ROOT, BACKUP_ROOT / str(job["local_subdir"]))


def _normalise_rel(rel: str | None) -> tuple[str, tuple[str, ...]]:
    rel = (rel or "").strip()
    while rel.startswith("/"):
        rel = rel[1:]
    rel = rel.rstrip("/")
    if not rel:
        return "", ()
    if any(ord(ch) < 32 for ch in rel):
        raise ValidationError("路径包含非法字符")
    path = PurePosixPath(rel)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValidationError("快照路径不合法")
    return str(path), tuple(path.parts)


def list_snapshots(job: Mapping) -> list[dict]:
    directory = _job_dir(job)
    if not directory.is_dir():
        return []
    result = []
    for entry in directory.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            continue
        if not SNAPSHOT_RE.fullmatch(entry.name):
            continue
        try:
            mtime = entry.stat().st_mtime
        except OSError:
            mtime = 0
        result.append(
            {
                "name": entry.name,
                "path": str(entry),
                "mtime": datetime.fromtimestamp(mtime, APP_TIMEZONE),
            }
        )
    result.sort(key=lambda item: item["name"], reverse=True)
    return result


def list_partials(job: Mapping) -> list[dict]:
    directory = _job_dir(job)
    if not directory.is_dir():
        return []
    result = []
    for entry in directory.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            continue
        if not (entry.name.startswith(".") and entry.name.endswith(".partial")):
            continue
        try:
            mtime = entry.stat().st_mtime
        except OSError:
            mtime = 0
        result.append(
            {
                "name": entry.name,
                "path": str(entry),
                "mtime": datetime.fromtimestamp(mtime, APP_TIMEZONE),
            }
        )
    result.sort(key=lambda item: item["mtime"], reverse=True)
    return result


def get_snapshot(job: Mapping, name: str) -> Path:
    if not SNAPSHOT_RE.fullmatch(name or ""):
        raise ValidationError("快照名称不合法")
    job_dir = _job_dir(job)
    candidate = job_dir / name
    if candidate.is_symlink():
        raise ValidationError("快照不存在")
    directory = ensure_within(job_dir, candidate)
    if not directory.is_dir():
        raise ValidationError("快照不存在")
    return directory


def browse(job: Mapping, name: str, rel: str | None) -> dict:
    snapshot = get_snapshot(job, name)
    relative, parts = _normalise_rel(rel)
    directory = ensure_within(snapshot, snapshot.joinpath(*parts) if parts else snapshot)
    if not directory.is_dir():
        raise ValidationError("目录不存在")
    entries = []
    truncated = False
    try:
        iterator = os.scandir(directory)
    except OSError as exc:
        raise ValidationError(f"无法读取目录：{exc}") from exc
    with iterator:
        for entry in iterator:
            if len(entries) >= MAX_BROWSE_ENTRIES:
                truncated = True
                break
            if entry.name == ".rsync-partial":
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if entry.is_symlink():
                kind = "link"
                size = None
            elif entry.is_dir(follow_symlinks=False):
                kind = "dir"
                size = None
            elif entry.is_file(follow_symlinks=False):
                kind = "file"
                size = info.st_size
            else:
                kind = "other"
                size = None
            child_rel = str(PurePosixPath(relative) / entry.name) if relative else entry.name
            entries.append(
                {
                    "name": entry.name,
                    "rel": child_rel,
                    "kind": kind,
                    "size": size,
                    "mtime": datetime.fromtimestamp(info.st_mtime, APP_TIMEZONE),
                    "link_target": os.readlink(entry.path) if kind == "link" else None,
                }
            )
    order = {"dir": 0, "file": 1, "link": 2, "other": 3}
    entries.sort(key=lambda item: (order[item["kind"]], item["name"].lower()))
    crumbs = [{"name": "快照根目录", "rel": ""}]
    current: list[str] = []
    for part in parts:
        current.append(part)
        crumbs.append({"name": part, "rel": "/".join(current)})
    parent = "/".join(parts[:-1]) if parts else None
    return {
        "snapshot": snapshot,
        "relative": relative,
        "entries": entries,
        "crumbs": crumbs,
        "parent": parent,
        "truncated": truncated,
        "limit": MAX_BROWSE_ENTRIES,
    }


def resolve_file(job: Mapping, name: str, rel: str | None) -> Path | None:
    snapshot = get_snapshot(job, name)
    relative, parts = _normalise_rel(rel)
    if not relative:
        return None
    target = snapshot.joinpath(*parts)
    try:
        target = ensure_within(snapshot, target)
    except ValidationError:
        return None
    if target.is_symlink():
        try:
            target = ensure_within(snapshot, target.resolve())
        except (OSError, ValidationError):
            return None
    if not target.is_file():
        return None
    return target


def delete_snapshot(job: Mapping, name: str) -> None:
    snapshot = get_snapshot(job, name)
    ensure_within(_job_dir(job), snapshot)
    shutil.rmtree(snapshot)
