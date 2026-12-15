"""Broker-owned trust anchor for the LocalSystem privileged-service audit.

The broker independently reads the fixed ProgramData audit files, verifies the
entire local hash chain, enforces continuity with its own persisted state, and
signs each strictly advancing head. This module never repairs source evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

FORMAT = "NOEXIF_PRIVILEGED_SERVICE_AUDIT_ANCHOR"
VERSION = 1


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def verify_files(audit_path: Path | str, head_path: Path | str) -> dict[str, Any]:
    """Independently verify the service audit log and local checkpoint read-only."""
    log_path, checkpoint_path = Path(audit_path), Path(head_path)
    raw = log_path.read_bytes()
    checkpoint_raw = checkpoint_path.read_bytes()
    head = json.loads(checkpoint_raw.decode("utf-8"))
    if not isinstance(head, dict) or head.get("format_version") != 1:
        raise ValueError("Unsupported service audit checkpoint format.")
    legacy_bytes, sequence = head.get("legacy_bytes"), head.get("sequence")
    if (not isinstance(legacy_bytes, int) or isinstance(legacy_bytes, bool) or legacy_bytes < 0
            or not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0):
        raise ValueError("Invalid service audit checkpoint counters.")
    if len(raw) < legacy_bytes:
        raise ValueError("Service audit log is shorter than its legacy baseline.")
    legacy_hash = _sha(raw[:legacy_bytes])
    if legacy_hash != head.get("legacy_sha256"):
        raise ValueError("Service audit legacy prefix hash mismatch.")
    chained = raw[legacy_bytes:]
    if chained and not chained.endswith(b"\n"):
        raise ValueError("Service audit ends with an incomplete event.")
    lines = chained.splitlines() if chained else []
    if len(lines) != sequence:
        raise ValueError("Service audit event count does not match its local checkpoint.")
    previous = legacy_hash
    event_hashes: list[str] = []
    for expected, line in enumerate(lines, 1):
        event = json.loads(line.decode("utf-8"))
        if not isinstance(event, dict):
            raise ValueError(f"Service audit event {expected} is not an object.")
        supplied = event.pop("event_hash", None)
        if event.get("sequence") != expected or event.get("previous_hash") != previous:
            raise ValueError(f"Service audit sequence or link mismatch at event {expected}.")
        calculated = _sha(canonical(event))
        if supplied != calculated:
            raise ValueError(f"Service audit event hash mismatch at event {expected}.")
        previous = supplied
        event_hashes.append(supplied)
    if previous != head.get("head_hash"):
        raise ValueError("Service audit head hash does not match the local checkpoint.")
    return {
        "legacy_bytes": legacy_bytes,
        "legacy_sha256": legacy_hash,
        "sequence": sequence,
        "head_hash": previous,
        "audit_bytes": len(raw),
        "audit_sha256": _sha(raw),
        "checkpoint_sha256": _sha(checkpoint_raw),
        "event_hashes": event_hashes,
    }


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _signed_record(snapshot: dict[str, Any], private_key, public_raw: bytes) -> dict[str, Any]:
    payload = {
        "format": FORMAT,
        "version": VERSION,
        "created_at_unix": int(time.time()),
        "legacy_bytes": snapshot["legacy_bytes"],
        "legacy_sha256": snapshot["legacy_sha256"],
        "sequence": snapshot["sequence"],
        "head_hash": snapshot["head_hash"],
        "audit_bytes": snapshot["audit_bytes"],
        "audit_sha256": snapshot["audit_sha256"],
        "checkpoint_sha256": snapshot["checkpoint_sha256"],
        "public_key_sha256": _sha(public_raw),
    }
    signature = private_key.sign(canonical(payload)).hex()
    return {"payload": payload, "signature_algorithm": "Ed25519", "signature": signature}


def initialize_anchor(*, audit_path: Path | str, head_path: Path | str,
                      state_path: Path | str, receipt_path: Path | str,
                      private_key, public_raw: bytes) -> dict[str, Any]:
    """Explicit trust-on-first-use initialization; refuses existing broker state."""
    state_file, receipt_file = Path(state_path), Path(receipt_path)
    if state_file.exists() or receipt_file.exists():
        raise FileExistsError("Broker trust anchor already exists; refusing to reinitialize or overwrite it.")
    snapshot = verify_files(audit_path, head_path)
    signed = _signed_record(snapshot, private_key, public_raw)
    state = {"state_version": 1, "accepted": signed}
    _atomic_json(state_file, state)
    _atomic_json(receipt_file, signed)
    return {"status": "INITIALIZED", "sequence": snapshot["sequence"], "head_hash": snapshot["head_hash"],
            "state_path": str(state_file), "receipt_path": str(receipt_file)}


def advance_anchor(*, audit_path: Path | str, head_path: Path | str,
                   state_path: Path | str, receipt_path: Path | str,
                   private_key, public_raw: bytes) -> dict[str, Any]:
    """Sign only a valid, strictly advancing chain that descends from broker state."""
    state_file, receipt_file = Path(state_path), Path(receipt_path)
    if not state_file.is_file():
        raise FileNotFoundError("Broker trust anchor is not initialized; explicit initialization is required.")
    state = json.loads(state_file.read_text(encoding="utf-8"))
    accepted = state.get("accepted") if isinstance(state, dict) else None
    payload = accepted.get("payload") if isinstance(accepted, dict) else None
    signature = accepted.get("signature") if isinstance(accepted, dict) else None
    if not isinstance(payload, dict) or not isinstance(signature, str):
        raise ValueError("Broker trust state is malformed.")
    # Verify broker state before trusting its sequence/hash.
    try:
        private_key.public_key().verify(bytes.fromhex(signature), canonical(payload))
    except Exception as exc:
        raise ValueError("Broker trust state signature is invalid.") from exc
    if payload.get("public_key_sha256") != _sha(public_raw):
        raise ValueError("Broker trust state belongs to a different signing identity.")

    snapshot = verify_files(audit_path, head_path)
    old_sequence = payload.get("sequence")
    if not isinstance(old_sequence, int) or snapshot["sequence"] <= old_sequence:
        raise ValueError("Rollback or non-advancing service audit checkpoint rejected.")
    if snapshot["legacy_bytes"] != payload.get("legacy_bytes") or snapshot["legacy_sha256"] != payload.get("legacy_sha256"):
        raise ValueError("Service audit legacy baseline changed since the broker anchor.")
    if old_sequence == 0:
        prior_hash = snapshot["legacy_sha256"]
    else:
        hashes = snapshot["event_hashes"]
        if len(hashes) < old_sequence:
            raise ValueError("Service audit history is shorter than the broker anchor.")
        prior_hash = hashes[old_sequence - 1]
    if prior_hash != payload.get("head_hash"):
        raise ValueError("Service audit history does not descend from the broker's previous anchor.")

    signed = _signed_record(snapshot, private_key, public_raw)
    _atomic_json(state_file, {"state_version": 1, "accepted": signed})
    _atomic_json(receipt_file, signed)
    return {"status": "ANCHORED", "sequence": snapshot["sequence"], "head_hash": snapshot["head_hash"],
            "receipt_path": str(receipt_file), "public_key_sha256": _sha(public_raw),
            "signed_record": signed}


def verify_signed_record(record: dict[str, Any], public_raw: bytes) -> dict[str, Any]:
    """Verify a broker receipt using the separately pinned Ed25519 public key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(record, dict) or record.get("signature_algorithm") != "Ed25519":
        raise ValueError("Unsupported or malformed service-audit anchor signature.")
    payload, signature = record.get("payload"), record.get("signature")
    if not isinstance(payload, dict) or not isinstance(signature, str):
        raise ValueError("Service-audit anchor receipt is incomplete.")
    if payload.get("format") != FORMAT or payload.get("version") != VERSION:
        raise ValueError("Service-audit anchor receipt format is unsupported.")
    if payload.get("public_key_sha256") != _sha(public_raw):
        raise ValueError("Service-audit anchor receipt public-key fingerprint mismatch.")
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(bytes.fromhex(signature), canonical(payload))
    except Exception as exc:
        raise ValueError("Service-audit anchor receipt signature verification failed.") from exc
    return payload
