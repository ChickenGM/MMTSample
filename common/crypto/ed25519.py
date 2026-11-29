"""Ed25519 signing/verification and deterministic canonical JSON (ADR-04, C3)."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json(obj: Any) -> bytes:
    """Serialize object deterministically (JCS-compatible sorted UTF-8 JSON)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate Base64-encoded (private_pem_b64, public_raw_b64) Ed25519 pair."""
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(priv_bytes).decode("ascii"), base64.b64encode(pub_bytes).decode("ascii")


def public_b64_from_private(priv_b64: str) -> str:
    """Derive Base64 raw public key from Base64 raw private key."""
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(pub).decode("ascii")


def _signing_input(
    device_id: str,
    epoch: int,
    version: int,
    expires_at: datetime | str,
    body_sha256: str,
) -> bytes:
    if isinstance(expires_at, datetime):
        dt = expires_at.astimezone(timezone.utc) if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
        exp_str = dt.isoformat().replace("+00:00", "Z")
    else:
        exp_str = str(expires_at)
    return f"{device_id}|{epoch}|{version}|{exp_str}|{body_sha256}".encode("utf-8")


def sign_policy(
    priv_b64: str,
    device_id: str,
    epoch: int,
    version: int,
    expires_at: datetime | str,
    body: dict[str, Any],
) -> tuple[str, str]:
    """Return (body_sha256, signature_b64) for a policy envelope."""
    body_hash = sha256_hex(canonical_json(body))
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
    msg = _signing_input(device_id, epoch, version, expires_at, body_hash)
    sig = priv.sign(msg)
    return body_hash, base64.b64encode(sig).decode("ascii")


def verify_policy_signature(
    pub_b64: str,
    device_id: str,
    epoch: int,
    version: int,
    expires_at: datetime | str,
    body: dict[str, Any],
    body_sha256: str,
    signature_b64: str,
) -> bool:
    """Verify body hash and Ed25519 signature."""
    computed_hash = sha256_hex(canonical_json(body))
    if computed_hash != body_sha256:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
        msg = _signing_input(device_id, epoch, version, expires_at, body_sha256)
        pub.verify(base64.b64decode(signature_b64), msg)
        return True
    except (InvalidSignature, ValueError):
        return False
