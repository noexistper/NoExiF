"""HMAC-authenticated client for the broker's privileged-service audit anchor."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pathlib import Path
from typing import Any

DEFAULT_URL = "http://127.0.0.1:8766/v1/anchor-privileged-service-audit"


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def request_service_audit_anchor() -> dict[str, Any]:
    token_path = os.environ.get("NOEXIF_SERVICE_AUDIT_BRIDGE_TOKEN_FILE")
    if not token_path:
        raise RuntimeError("NOEXIF_SERVICE_AUDIT_BRIDGE_TOKEN_FILE is not configured.")
    token = Path(token_path).read_bytes().strip()
    if len(token) < 32:
        raise RuntimeError("Service-audit bridge token is missing or too short.")
    body = {"request_id": uuid.uuid4().hex, "timestamp": int(time.time())}
    mac = hmac.new(token, _canonical(body), hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        os.environ.get("NOEXIF_SERVICE_AUDIT_BRIDGE_URL", DEFAULT_URL),
        data=_canonical({"body": body, "hmac": mac}),
        headers={"Content-Type": "application/json", "Connection": "close"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            result = json.loads(response.read(32 * 1024).decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise RuntimeError(f"Privileged-service audit anchor broker is unavailable: {error}") from error
    if not isinstance(result, dict) or result.get("status") != "ANCHORED":
        raise RuntimeError("Privileged-service audit anchor broker rejected the request.")
    signed = result.get("result", {}).get("signed_record")
    public_path = os.environ.get("NOEXIF_CHECKPOINT_PUBLIC_KEY_FILE")
    if not public_path:
        raise RuntimeError("NOEXIF_CHECKPOINT_PUBLIC_KEY_FILE is not configured for receipt verification.")
    public_raw = Path(public_path).read_bytes()
    if len(public_raw) != 32 or not isinstance(signed, dict):
        raise RuntimeError("Broker returned an incomplete signed audit-anchor receipt.")
    payload, signature = signed.get("payload"), signed.get("signature")
    if not isinstance(payload, dict) or payload.get("public_key_sha256") != hashlib.sha256(public_raw).hexdigest():
        raise RuntimeError("Broker receipt public-key fingerprint does not match the pinned key.")
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(bytes.fromhex(signature), _canonical(payload))
    except Exception as error:
        raise RuntimeError("Broker receipt signature verification failed.") from error
    return result
