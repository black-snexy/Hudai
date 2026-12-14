"""Envelope crypto for the C2 — mirror of the agent's Crypto.kt.

AES-256-GCM, nonce(12) || ciphertext || tag(16), base64, JSON inside.
Plaintext carries ts; the server rejects envelopes outside a 120s window
and refuses a nonce it has already seen (replay cache).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12
TS_WINDOW = 120  # seconds


def set_ts_window(seconds: float) -> None:
    """Lab-only escape hatch: lab boxes (BlueStacks/VMs) often carry a clock
    that drifts hours from the host. Field default stays at 120s."""
    global TS_WINDOW
    TS_WINDOW = seconds


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def seal(key: bytes, obj: Dict[str, Any]) -> str:
    plaintext = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return json.dumps({"e": b64(nonce + ct)})


def open_env(key: bytes, envelope: str, now: float | None = None) -> Dict[str, Any]:
    """Decrypt + validate ts window. Raises ValueError on any failure."""
    try:
        env = json.loads(envelope)
        blob = unb64(env["e"])
    except Exception as exc:  # noqa: BLE001 — any malformed input is a reject
        raise ValueError("malformed envelope") from exc

    if len(blob) <= NONCE_LEN + 16:
        raise ValueError("short blob")
    try:
        plaintext = AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], None)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("decrypt failed") from exc

    obj = json.loads(plaintext)
    ts = float(obj.get("ts", 0))
    if ts > 1e11:  # legacy field build sent ms — normalise to seconds
        ts /= 1000.0
    current = time.time() if now is None else now
    if abs(current - ts) > TS_WINDOW:
        raise ValueError("stale envelope")
    return obj


class ReplayCache:
    """Nonce ledger — an envelope is good for one landing only."""

    def __init__(self, window: int = TS_WINDOW * 2) -> None:
        self._seen: Dict[str, float] = {}
        self._window = window

    def fresh(self, envelope: str) -> bool:
        now = time.time()
        window = TS_WINDOW * 2  # tracks the active ts window (lab-widened too)
        # purge expired first — cache stays bounded under normal traffic
        expired = [k for k, exp in self._seen.items() if exp < now]
        for k in expired:
            del self._seen[k]
        if envelope in self._seen:
            return False
        self._seen[envelope] = now + window
        return True
