"""Windows DPAPI wrapper for protecting agent local secrets (F5)."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import sys

from common.crypto.aes import decrypt_field, encrypt_field


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def protect_secret(plaintext: str, machine_scope: bool = False) -> str:
    """Protect a secret using Windows DPAPI (CryptProtectData), with AES fallback if unavailable."""
    if sys.platform != "win32":
        return "aes:" + (encrypt_field(plaintext) or "")
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        raw = plaintext.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = _DATA_BLOB()
        flags = 0x04 if machine_scope else 0x00  # CRYPTPROTECT_LOCAL_MACHINE
        if not crypt32.CryptProtectData(
            ctypes.byref(in_blob), None, None, None, None, flags, ctypes.byref(out_blob)
        ):
            raise OSError("CryptProtectData failed")
        try:
            protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
        return "dpapi:" + base64.b64encode(protected).decode("ascii")
    except Exception:
        return "aes:" + (encrypt_field(plaintext) or "")


def unprotect_secret(token: str) -> str:
    """Unprotect a secret protected by protect_secret."""
    if token.startswith("aes:"):
        return decrypt_field(token[4:]) or ""
    if not token.startswith("dpapi:"):
        return token
    raw = base64.b64decode(token[6:])
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("CryptUnprotectData failed")
    try:
        plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)
    return plain.decode("utf-8")
