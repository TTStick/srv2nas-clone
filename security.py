from __future__ import annotations

import os
import secrets
import stat

from cryptography.fernet import Fernet, InvalidToken
from werkzeug.security import check_password_hash, generate_password_hash

from config import FERNET_KEY_PATH, SECRET_KEY_PATH


def load_or_create_bytes(path, length: int) -> bytes:
    try:
        data = path.read_bytes()
        if data:
            return data
    except FileNotFoundError:
        pass
    data = secrets.token_bytes(length)
    path.write_bytes(data)
    os.chmod(path, 0o600)
    return data


def load_secret_key() -> str:
    return load_or_create_bytes(SECRET_KEY_PATH, 48).hex()


def _load_fernet() -> Fernet:
    try:
        key = FERNET_KEY_PATH.read_bytes().strip()
        if key:
            return Fernet(key)
    except FileNotFoundError:
        pass
    key = Fernet.generate_key()
    FERNET_KEY_PATH.write_bytes(key)
    os.chmod(FERNET_KEY_PATH, 0o600)
    return Fernet(key)


_fernet: Fernet | None = None


def encrypt_secret(plaintext: str | None) -> str | None:
    global _fernet
    if not plaintext:
        return None
    if _fernet is None:
        _fernet = _load_fernet()
    return _fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str | None) -> str | None:
    global _fernet
    if not token:
        return None
    if _fernet is None:
        _fernet = _load_fernet()
    try:
        return _fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return check_password_hash(password_hash, password)
    except (ValueError, TypeError):
        return False


def file_is_private(path) -> bool:
    mode = stat.S_IMODE(path.stat().st_mode)
    return mode & 0o077 == 0
