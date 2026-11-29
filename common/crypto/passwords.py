"""Password hashing (Argon2id) and offline scrypt uninstall verifier."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from passlib.context import CryptContext

_pwd_ctx = CryptContext(schemes=["argon2"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hash parent password using Argon2id."""
    return _pwd_ctx.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify parent password against Argon2id hash."""
    try:
        return _pwd_ctx.verify(password, password_hash)
    except Exception:
        return False


def create_offline_verifier(secret: str) -> str:
    """Create salted scrypt verifier for offline legal uninstall verification."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode("ascii") + "$" + base64.b64encode(derived).decode("ascii")


def verify_offline_verifier(secret: str, stored: str) -> bool:
    """Verify password against stored offline scrypt verifier."""
    try:
        prefix, salt_b64, dk_b64 = stored.split("$")
        if prefix != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False
