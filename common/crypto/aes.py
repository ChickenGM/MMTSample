"""AES-256-GCM field encryption for sensitive DB columns (F5)."""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def normalize_aes_key(raw_key: str | bytes | None) -> bytes:
    """Derive a 32-byte AES-256 key from env string or raw bytes."""
    if raw_key is None:
        raw_key = os.environ.get("OGK_ENC_KEY", "")
    if isinstance(raw_key, str):
        if not raw_key:
            # Deterministic dev fallback ONLY when env var unset; production sets OGK_ENC_KEY
            return hashlib.sha256(b"ogk-dev-only-set-OGK_ENC_KEY-in-prod").digest()
        try:
            decoded = base64.b64decode(raw_key, validate=True)
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
        return hashlib.sha256(raw_key.encode("utf-8")).digest()
    if len(raw_key) == 32:
        return raw_key
    return hashlib.sha256(raw_key).digest()


def encrypt_field(plaintext: str | None, key: bytes | None = None, aad: bytes = b"") -> str | None:
    """Encrypt string with AES-256-GCM; return 'v1:<b64(nonce+ciphertext)>'."""
    if plaintext is None:
        return None
    k = normalize_aes_key(key)
    nonce = os.urandom(12)
    ct = AESGCM(k).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return "v1:" + base64.b64encode(nonce + ct).decode("ascii")


def decrypt_field(token: str | None, key: bytes | None = None, aad: bytes = b"") -> str | None:
    """Decrypt string encrypted by encrypt_field."""
    if token is None:
        return None
    if not token.startswith("v1:"):
        return token
    k = normalize_aes_key(key)
    blob = base64.b64decode(token[3:])
    nonce, ct = blob[:12], blob[12:]
    pt = AESGCM(k).decrypt(nonce, ct, aad)
    return pt.decode("utf-8")
