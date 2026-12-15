"""Authenticated loopback client for the NoExiF checkpoint signing broker.

The broker runs as the Windows account that owns the existing DPAPI key. The
main API receives signatures only; private key material never crosses IPC.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

DEFAULT_URL = "http://127.0.0.1:8766/v1/sign-checkpoint"


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _token() -> bytes:
    token_path = os.environ.get("NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE")
    if not token_path:
        raise RuntimeError("Checkpoint signing bridge is enabled but NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE is not configured.")
    token = Path(token_path).read_bytes().strip()
    if len(token) < 32:
        raise RuntimeError("Checkpoint signing bridge token is missing or too short.")
    return token


def request_signature(*, case_dir: Path | str, investigator: str, checkpoint_id: str, created_at: str) -> dict:
    body = {
        "case_dir": str(Path(case_dir).resolve(strict=True)),
        "investigator": investigator,
        "checkpoint_id": checkpoint_id,
        "created_at": created_at,
        "request_id": uuid.uuid4().hex,
        "timestamp": int(time.time()),
    }
    raw = _canonical(body)
    signature = hmac.new(_token(), raw, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        os.environ.get("NOEXIF_CHECKPOINT_BRIDGE_URL", DEFAULT_URL),
        data=_canonical({"body": body, "hmac": signature}),
        headers={"Content-Type": "application/json", "Connection": "close"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            result = json.loads(response.read(64 * 1024).decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise RuntimeError(f"Checkpoint signing broker is unavailable: {error}") from error
    if not isinstance(result, dict) or result.get("status") != "SIGNED":
        raise RuntimeError("Checkpoint signing broker rejected the request.")
    return result
