"""Local At-Rest Credential Encryption using Windows DPAPI (Zero External Dependencies).

Encrypts sensitive API tokens, keys, and secrets before persisting to disk
(config.json and portfolio.db) using the current Windows user's DPAPI key
via ctypes (crypt32.CryptProtectData / CryptUnprotectData).

Encrypted values are prefixed with 'dpapi:' followed by base64 ciphertext.
Legacy plaintext values (without prefix) are read transparently and migrated
automatically on save/load.
"""

import base64
import ctypes
from ctypes import wintypes
import os
import sys

DPAPI_PREFIX = "dpapi:"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def is_encrypted(value: str) -> bool:
    """Returns True if value is already DPAPI-encrypted."""
    return isinstance(value, str) and value.startswith(DPAPI_PREFIX)


def _dpapi_protect(raw_bytes: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
    blob_in = _DATA_BLOB(len(raw_bytes), buf)
    blob_out = _DATA_BLOB()

    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    ):
        raise OSError(f"CryptProtectData failed with error {ctypes.GetLastError()}")

    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(enc_bytes: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    buf = ctypes.create_string_buffer(enc_bytes, len(enc_bytes))
    blob_in = _DATA_BLOB(len(enc_bytes), buf)
    blob_out = _DATA_BLOB()

    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    ):
        raise OSError(f"CryptUnprotectData failed with error {ctypes.GetLastError()}")

    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def encrypt_secret(plaintext: str) -> str:
    """Encrypts a non-empty secret string using Windows DPAPI.
    Idempotent: already encrypted values or empty strings are returned as-is.
    """
    if not plaintext or not isinstance(plaintext, str):
        return "" if plaintext is None else str(plaintext)
    if is_encrypted(plaintext):
        return plaintext
    if os.name != "nt":
        return plaintext
    try:
        protected = _dpapi_protect(plaintext.encode("utf-8"))
        b64 = base64.b64encode(protected).decode("ascii")
        return f"{DPAPI_PREFIX}{b64}"
    except Exception as exc:
        print(f"[FlareSuite Crypto] Warning: DPAPI encrypt failed: {exc}", file=sys.stderr)
        return plaintext


def decrypt_secret(value: str) -> str:
    """Decrypts a 'dpapi:...' encrypted secret. Plaintext strings pass through unchanged."""
    if not value or not isinstance(value, str):
        return ""
    if not is_encrypted(value):
        return value
    if os.name != "nt":
        return ""
    try:
        raw_b64 = value[len(DPAPI_PREFIX):]
        enc_bytes = base64.b64decode(raw_b64)
        return _dpapi_unprotect(enc_bytes).decode("utf-8")
    except Exception as exc:
        print(f"[FlareSuite Crypto] Warning: DPAPI decrypt failed: {exc}", file=sys.stderr)
        return ""
