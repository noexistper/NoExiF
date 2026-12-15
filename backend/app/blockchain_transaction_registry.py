"""Persistent local registry for NoExiF blockchain transaction metadata.

Stores public transaction metadata only. Never stores wallet keys or raw signed
transactions. Writes are atomic and transaction changes are recorded in a
SHA-256 hash-linked audit history.

Stage 6.5 adds a separately stored audit-head anchor. The sidecar detects
truncation of the JSON audit history when the sidecar remains intact. It is
not a substitute for an external/WORM anchor: an attacker able to replace both
files can replace both histories.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_registry_lock = threading.RLock()
_FORBIDDEN_FIELDS = ("private_key", "raw_transaction", "signed_transaction")
_ZERO_HASH = "0" * 64
_AUDIT_ANCHOR_FORMAT = "NOEXIF_BLOCKCHAIN_AUDIT_HEAD"
_ALLOWED_TRANSITIONS = {
    "PENDING": {"PENDING", "MINED", "FAILED", "ANCHORED"},
    "MINED": {"MINED"},
    "FAILED": {"FAILED"},
    "ANCHORED": {"ANCHORED"},
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _registry_path(anchor_root: Path | str) -> Path:
    return Path(anchor_root) / "blockchain_transactions.json"


def _audit_anchor_path(anchor_root: Path | str) -> Path:
    return Path(anchor_root) / "blockchain_transactions.audit_head.json"


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _clean_record(record: dict[str, Any]) -> dict[str, Any]:
    clean = dict(record)
    for field in _FORBIDDEN_FIELDS:
        clean.pop(field, None)
    return clean


def _read(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {
            "format": "NOEXIF_BLOCKCHAIN_TRANSACTION_REGISTRY",
            "version": 1,
            "records": [],
            "verification_history": [],
            "audit_history": [],
        }
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("records"), list):
        raise ValueError("Blockchain transaction registry is malformed.")
    if not isinstance(data.get("verification_history", []), list):
        raise ValueError("Blockchain verification history is malformed.")
    if not isinstance(data.get("audit_history", []), list):
        raise ValueError("Blockchain audit history is malformed.")
    data.setdefault("verification_history", [])
    data.setdefault("audit_history", [])
    return data


def _write_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=".blockchain-registry-", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _write_json_atomic(path: Path, data: dict[str, Any], prefix: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _read_audit_anchor(anchor_root: Path | str) -> dict[str, Any] | None:
    path = _audit_anchor_path(anchor_root)
    if not path.exists():
        return None
    try:
        anchor = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("Blockchain audit head anchor is unreadable.") from exc
    if not isinstance(anchor, dict):
        raise ValueError("Blockchain audit head anchor is malformed.")
    if anchor.get("version") == 1:
        if anchor.get("format") != _AUDIT_ANCHOR_FORMAT:
            raise ValueError("Blockchain audit head anchor is malformed.")
        # Legacy Stage 6.5 anchor: readable only for explicit signed migration.
        if (
            not isinstance(anchor.get("sequence"), int)
            or isinstance(anchor.get("sequence"), bool)
            or anchor["sequence"] < 0
            or not isinstance(anchor.get("head_hash"), str)
        ):
            raise ValueError("Blockchain audit head anchor is malformed.")
        return anchor
    if anchor.get("version") != 2 or anchor.get("format") != "NOEXIF_BLOCKCHAIN_AUDIT_HEAD_SIGNATURE":
        raise ValueError("Unsupported blockchain audit head anchor version.")
    from app import audit_trust_anchor
    if not audit_trust_anchor.verify_blockchain_audit_head(anchor_root, anchor):
        raise ValueError("BLOCKCHAIN_AUDIT_HEAD_SIGNATURE_INVALID: signed audit head cannot be trusted.")
    if (
        not isinstance(anchor.get("sequence"), int)
        or isinstance(anchor.get("sequence"), bool)
        or anchor["sequence"] < 0
        or not isinstance(anchor.get("head_hash"), str)
        or len(anchor["head_hash"]) != 64
    ):
        raise ValueError("Blockchain audit head anchor is malformed.")
    return anchor


def _write_audit_anchor(
    anchor_root: Path | str, sequence: int, head_hash: str, *, create_key: bool = False
) -> None:
    from app import audit_trust_anchor
    updated_at = _now()
    anchor = audit_trust_anchor.sign_blockchain_audit_head(
        anchor_root, sequence=sequence, head_hash=head_hash,
        updated_at=updated_at, create_key=create_key,
    )
    _write_json_atomic(
        _audit_anchor_path(anchor_root), anchor, ".blockchain-audit-head-"
    )


def _validate_transition(previous: dict[str, Any] | None, incoming: dict[str, Any]) -> None:
    new_status = incoming.get("status")
    if new_status is None:
        return
    new_status = str(new_status).upper()
    if previous is None or previous.get("status") is None:
        if new_status not in _ALLOWED_TRANSITIONS:
            raise ValueError(f"Invalid transaction status: {new_status}")
        return
    old_status = str(previous.get("status")).upper()
    if new_status not in _ALLOWED_TRANSITIONS.get(old_status, {old_status}):
        raise ValueError(
            f"Invalid transaction status transition: {old_status} -> {new_status}"
        )


def _append_audit(
    data: dict[str, Any],
    action: str,
    record: dict[str, Any],
    before: dict[str, Any] | None,
) -> None:
    history = data.setdefault("audit_history", [])
    previous_hash = history[-1].get("event_hash", _ZERO_HASH) if history else _ZERO_HASH
    event = {
        "sequence": len(history) + 1,
        "timestamp": _now(),
        "action": action,
        "transaction_hash": record.get("transaction_hash"),
        "checkpoint_id": record.get("checkpoint_id"),
        "chain_id": record.get("chain_id"),
        "previous_hash": previous_hash,
        "before_record": before,
        "after_record": dict(record),
    }
    event["event_hash"] = _digest(event)
    history.append(event)


def _verify_chain_data(data: dict[str, Any]) -> dict[str, Any]:
    history = data.get("audit_history", [])
    previous_hash = _ZERO_HASH
    latest_by_hash: dict[str, dict[str, Any]] = {}

    for index, event in enumerate(history, start=1):
        if not isinstance(event, dict):
            return {
                "valid": False, "entries_checked": index - 1,
                "first_invalid_sequence": index, "reason": "MALFORMED_AUDIT_EVENT",
            }
        if event.get("sequence") != index or event.get("previous_hash") != previous_hash:
            return {
                "valid": False, "entries_checked": index - 1,
                "first_invalid_sequence": index, "reason": "CHAIN_LINK_MISMATCH",
            }
        supplied_hash = event.get("event_hash")
        payload = dict(event)
        payload.pop("event_hash", None)
        if not isinstance(supplied_hash, str) or supplied_hash != _digest(payload):
            return {
                "valid": False, "entries_checked": index - 1,
                "first_invalid_sequence": index, "reason": "EVENT_HASH_MISMATCH",
            }
        tx_hash = event.get("transaction_hash")
        after = event.get("after_record")
        if tx_hash and isinstance(after, dict):
            latest_by_hash[str(tx_hash).lower()] = after
        previous_hash = supplied_hash

    current_by_hash: dict[str, dict[str, Any]] = {}
    for item in data.get("records", []):
        tx_hash = item.get("transaction_hash")
        if tx_hash:
            key = str(tx_hash).lower()
            if key in current_by_hash:
                return {
                    "valid": False, "entries_checked": len(history),
                    "first_invalid_sequence": None, "reason": "DUPLICATE_CURRENT_TRANSACTION",
                }
            current_by_hash[key] = item

    for tx_hash, audited_record in latest_by_hash.items():
        current = current_by_hash.get(tx_hash)
        if current is None or current != audited_record:
            return {
                "valid": False, "entries_checked": len(history),
                "first_invalid_sequence": None, "reason": "CURRENT_RECORD_MISMATCH",
            }

    untracked = sorted(set(current_by_hash) - set(latest_by_hash))
    if untracked:
        return {
            "valid": False, "entries_checked": len(history),
            "first_invalid_sequence": None, "reason": "UNTRACKED_RECORDS",
            "untracked_transaction_hashes": untracked,
        }

    return {
        "valid": True,
        "entries_checked": len(history),
        "untracked_records": 0,
        "head_hash": previous_hash,
        "reason": None,
    }


def _ensure_anchor_before_write(anchor_root: Path | str, data: dict[str, Any]) -> None:
    """Refuse to extend legacy/unanchored history without explicit initialization."""
    anchor = _read_audit_anchor(anchor_root)
    history = data.get("audit_history", [])
    if anchor is None:
        if history:
            raise ValueError(
                "AUDIT_HEAD_ANCHOR_MISSING: verify and explicitly initialize "
                "the existing audit history before writing."
            )
        raise ValueError(
            "SIGNED_AUDIT_HEAD_NOT_INITIALIZED: explicitly initialize the signed audit head before writing."
        )
    if anchor.get("version") != 2:
        raise ValueError(
            "SIGNED_AUDIT_HEAD_NOT_INITIALIZED: explicitly migrate the Stage 6.5 anchor before writing."
        )
    checked = _verify_chain_data(data)
    if not checked["valid"]:
        raise ValueError(
            f"AUDIT_CHAIN_INVALID: refusing registry write ({checked['reason']})."
        )
    if (
        anchor.get("sequence") != len(history)
        or anchor.get("head_hash") != checked["head_hash"]
    ):
        raise ValueError(
            "AUDIT_HEAD_ANCHOR_MISMATCH: refusing registry write until explicit recovery."
        )


def _persist_with_audit_anchor(path: Path, data: dict[str, Any]) -> None:
    _write_atomic(path, data)
    history = data.get("audit_history", [])
    head_hash = history[-1]["event_hash"] if history else _ZERO_HASH
    _write_audit_anchor(path.parent, len(history), head_hash)


def upsert_transaction(anchor_root: Path | str, record: dict[str, Any]) -> dict[str, Any]:
    """Insert or update a transaction, rejecting identity conflicts and invalid states."""
    path = _registry_path(anchor_root)
    clean = _clean_record(record)
    tx_hash = clean.get("transaction_hash")
    checkpoint_id = clean.get("checkpoint_id")
    chain_id = clean.get("chain_id")

    with _registry_lock:
        data = _read(path)
        _ensure_anchor_before_write(anchor_root, data)
        by_hash = None
        by_checkpoint = None
        for item in data["records"]:
            existing_hash = str(item.get("transaction_hash") or "").lower()
            if tx_hash and existing_hash == str(tx_hash).lower():
                by_hash = item
            if checkpoint_id and item.get("checkpoint_id") == checkpoint_id and item.get("chain_id") == chain_id:
                by_checkpoint = item

        if by_hash is not None and by_checkpoint is not None and by_hash is not by_checkpoint:
            raise ValueError("Transaction hash and checkpoint identity refer to different registry records.")
        if by_checkpoint is not None and tx_hash and str(by_checkpoint.get("transaction_hash") or "").lower() != str(tx_hash).lower():
            raise ValueError("DUPLICATE_CHECKPOINT: this checkpoint and chain already have a different transaction hash.")
        if by_hash is not None:
            if checkpoint_id and by_hash.get("checkpoint_id") not in (None, checkpoint_id):
                raise ValueError("DUPLICATE_TRANSACTION_HASH: transaction hash is already assigned to another checkpoint.")
            if chain_id is not None and by_hash.get("chain_id") not in (None, chain_id):
                raise ValueError("DUPLICATE_TRANSACTION_HASH: transaction hash is already assigned to another chain.")

        match = by_hash or by_checkpoint
        now = _now()
        if match is None:
            if "status" in clean:
                _validate_transition(None, clean)
            clean["first_recorded_at"] = now
            clean["last_updated_at"] = now
            data["records"].append(clean)
            after = dict(clean)
            action = "TRANSACTION_CREATED"
            before = None
        else:
            before = dict(match)
            _validate_transition(match, clean)
            match.update(clean)
            match["last_updated_at"] = now
            clean = dict(match)
            after = dict(match)
            action = "TRANSACTION_UPDATED"
        _append_audit(data, action, after, before)
        _persist_with_audit_anchor(path, data)
        return clean


def add_verification(anchor_root: Path | str, record: dict[str, Any]) -> None:
    path = _registry_path(anchor_root)
    item = _clean_record(record)
    with _registry_lock:
        data = _read(path)
        _ensure_anchor_before_write(anchor_root, data)
        item["verified_at"] = _now()
        data["verification_history"].append(item)
        _append_audit(data, "TRANSACTION_VERIFIED", item, None)
        _persist_with_audit_anchor(path, data)


def list_transactions(anchor_root: Path | str, case_number: str | None = None) -> dict[str, Any]:
    path = _registry_path(anchor_root)
    with _registry_lock:
        data = _read(path)
    records = data["records"]
    if case_number:
        records = [item for item in records if item.get("case_number") == case_number]
    return {
        "format": data.get("format"),
        "version": data.get("version"),
        "total": len(records),
        "records": sorted(records, key=lambda item: item.get("last_updated_at", ""), reverse=True),
        "verification_history": [
            item for item in data.get("verification_history", [])
            if not case_number or item.get("case_number") == case_number
        ],
    }


def update_transaction(
    anchor_root: Path | str,
    transaction_hash: str,
    updates: dict[str, Any],
) -> dict[str, Any] | None:
    """Update an existing transaction by hash, enforcing state transitions and auditing changes."""
    path = _registry_path(anchor_root)
    target = transaction_hash.lower()
    clean = _clean_record(updates)
    with _registry_lock:
        data = _read(path)
        _ensure_anchor_before_write(anchor_root, data)
        for item in data["records"]:
            if str(item.get("transaction_hash", "")).lower() == target:
                before = dict(item)
                _validate_transition(item, clean)
                item.update(clean)
                item["last_updated_at"] = _now()
                after = dict(item)
                _append_audit(data, "TRANSACTION_UPDATED", after, before)
                _persist_with_audit_anchor(path, data)
                return after
    return None


def verify_transaction_audit(anchor_root: Path | str) -> dict[str, Any]:
    """Verify event hashes, sequence, current records and the separately stored head anchor."""
    path = _registry_path(anchor_root)
    with _registry_lock:
        data = _read(path)
        try:
            anchor = _read_audit_anchor(anchor_root)
        except ValueError as exc:
            return {
                "valid": False,
                "entries_checked": len(data.get("audit_history", [])),
                "first_invalid_sequence": None,
                "reason": "BLOCKCHAIN_AUDIT_HEAD_SIGNATURE_INVALID",
                "message": str(exc),
            }

    history = data.get("audit_history", [])
    # Check the independently stored sequence first. This distinguishes a
    # deleted tail from the resulting current-record snapshot mismatch.
    if anchor is not None and anchor["sequence"] > len(history):
        # A removed middle entry breaks the retained chain; a removed tail
        # leaves a valid shorter prefix. Prefer the more precise diagnosis.
        prior_hash = _ZERO_HASH
        for index, event in enumerate(history, start=1):
            if (
                not isinstance(event, dict)
                or event.get("sequence") != index
                or event.get("previous_hash") != prior_hash
            ):
                return {
                    "valid": False,
                    "entries_checked": index - 1,
                    "first_invalid_sequence": index,
                    "reason": "CHAIN_LINK_MISMATCH",
                }
            supplied = event.get("event_hash")
            payload = dict(event)
            payload.pop("event_hash", None)
            if not isinstance(supplied, str) or supplied != _digest(payload):
                return {
                    "valid": False,
                    "entries_checked": index - 1,
                    "first_invalid_sequence": index,
                    "reason": "EVENT_HASH_MISMATCH",
                }
            prior_hash = supplied
        return {
            "valid": False,
            "entries_checked": len(history),
            "first_invalid_sequence": len(history) + 1,
            "reason": "AUDIT_HISTORY_TRUNCATED",
            "anchored_sequence": anchor["sequence"],
        }
    result = _verify_chain_data(data)
    if not result["valid"]:
        return result
    if anchor is None:
        return {
            "valid": False,
            "entries_checked": len(history),
            "first_invalid_sequence": None,
            "reason": "AUDIT_HEAD_ANCHOR_MISSING",
            "recovery_required": True,
        }
    if anchor.get("version") != 2:
        return {
            "valid": False,
            "entries_checked": len(history),
            "first_invalid_sequence": None,
            "reason": "SIGNED_AUDIT_HEAD_NOT_INITIALIZED",
            "recovery_required": True,
        }
    anchored_hash = _ZERO_HASH if anchor["sequence"] == 0 else history[anchor["sequence"] - 1]["event_hash"]
    if anchor["head_hash"] != anchored_hash:
        return {
            "valid": False,
            "entries_checked": len(history),
            "first_invalid_sequence": anchor["sequence"] or 1,
            "reason": "AUDIT_HEAD_ANCHOR_MISMATCH",
        }
    if anchor["sequence"] < len(history):
        return {
            "valid": False,
            "entries_checked": len(history),
            "first_invalid_sequence": anchor["sequence"] + 1,
            "reason": "AUDIT_HEAD_BEHIND_REGISTRY",
            "recovery_required": True,
        }
    result["anchored_sequence"] = anchor["sequence"]
    return result


def initialize_transaction_audit_anchor(anchor_root: Path | str) -> dict[str, Any]:
    """Explicitly establish a baseline for a valid legacy audit history.

    This cannot prove that older, unanchored history was never truncated. The
    returned warning makes that trust boundary explicit to the caller.
    """
    with _registry_lock:
        data = _read(_registry_path(anchor_root))
        existing = _read_audit_anchor(anchor_root)
        if existing is not None:
            raise ValueError("AUDIT_HEAD_ANCHOR_ALREADY_EXISTS: use recovery if it is stale.")
        checked = _verify_chain_data(data)
        if not checked["valid"]:
            raise ValueError(
                f"AUDIT_CHAIN_INVALID: cannot initialize anchor ({checked['reason']})."
            )
        _write_audit_anchor(anchor_root, checked["entries_checked"], checked["head_hash"], create_key=True)
        return {
            "initialized": True,
            "sequence": checked["entries_checked"],
            "head_hash": checked["head_hash"],
            "warning": "LEGACY_HISTORY_BASELINE_TRUSTED; prior truncation cannot be ruled out.",
        }


def recover_transaction_audit_anchor(anchor_root: Path | str) -> dict[str, Any]:
    """Advance a stale anchor only when it matches an intact prefix of the valid chain."""
    with _registry_lock:
        data = _read(_registry_path(anchor_root))
        anchor = _read_audit_anchor(anchor_root)
        if anchor is None:
            raise ValueError(
                "AUDIT_HEAD_ANCHOR_MISSING: use explicit initialization for legacy history."
            )
        if anchor.get("version") != 2:
            raise ValueError("SIGNED_AUDIT_HEAD_NOT_INITIALIZED: migrate the legacy head before recovery.")
        checked = _verify_chain_data(data)
        if not checked["valid"]:
            raise ValueError(
                f"AUDIT_CHAIN_INVALID: recovery refused ({checked['reason']})."
            )
        history = data.get("audit_history", [])
        if anchor["sequence"] > len(history):
            raise ValueError("AUDIT_HISTORY_TRUNCATED: recovery cannot restore missing events.")
        expected = _ZERO_HASH if anchor["sequence"] == 0 else history[anchor["sequence"] - 1]["event_hash"]
        if anchor["head_hash"] != expected:
            raise ValueError("AUDIT_HEAD_ANCHOR_MISMATCH: recovery refused.")
        if anchor["sequence"] == len(history):
            return {
                "recovered": False,
                "sequence": anchor["sequence"],
                "head_hash": anchor["head_hash"],
                "reason": "ALREADY_CURRENT",
            }
        _write_audit_anchor(anchor_root, len(history), checked["head_hash"])
        return {
            "recovered": True,
            "sequence": len(history),
            "head_hash": checked["head_hash"],
            "reason": "ANCHOR_ADVANCED_TO_VALID_REGISTRY_HEAD",
        }


def initialize_signed_transaction_audit_anchor(anchor_root: Path | str) -> dict[str, Any]:
    """Explicitly migrate a valid Stage 6.5 unsigned head to a dedicated Ed25519-signed head."""
    with _registry_lock:
        data = _read(_registry_path(anchor_root))
        existing = _read_audit_anchor(anchor_root)
        if existing is None:
            raise ValueError("AUDIT_HEAD_ANCHOR_MISSING: initialise the Stage 6.5 baseline first.")
        if existing.get("version") == 2:
            return {
                "initialized": False,
                "sequence": existing["sequence"],
                "head_hash": existing["head_hash"],
                "reason": "SIGNED_ANCHOR_ALREADY_INITIALIZED",
            }
        checked = _verify_chain_data(data)
        if not checked["valid"]:
            raise ValueError(f"AUDIT_CHAIN_INVALID: signed migration refused ({checked['reason']}).")
        history = data.get("audit_history", [])
        expected_hash = _ZERO_HASH if not history else history[-1]["event_hash"]
        if existing["sequence"] != len(history) or existing["head_hash"] != expected_hash:
            raise ValueError("AUDIT_HEAD_ANCHOR_MISMATCH: legacy head does not match the current valid registry.")
        _write_audit_anchor(
            anchor_root, len(history), expected_hash, create_key=True
        )
        return {
            "initialized": True,
            "sequence": len(history),
            "head_hash": expected_hash,
            "signing_identity": "DEDICATED_BLOCKCHAIN_AUDIT_HEAD_ED25519",
            "warning": "LEGACY_HISTORY_BASELINE_TRUSTED; prior truncation cannot be ruled out.",
        }
