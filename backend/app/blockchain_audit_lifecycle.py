"""Read-only startup and runtime status for the blockchain audit trust lifecycle."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app import audit_trust_anchor
from app.blockchain_audit_verifier import verify_blockchain_audit_bundle


def get_blockchain_audit_lifecycle_status(
    anchor_root: str | Path | None = None,
) -> dict[str, Any]:
    """Return current audit integrity and whether guarded blockchain writes may proceed.

    This function is deliberately read-only: it never creates an anchor, registry,
    key, keyring, backup, or recovery record.
    """
    try:
        root = Path(anchor_root) if anchor_root is not None else audit_trust_anchor._default_anchor_root()
        report = verify_blockchain_audit_bundle(root)
        valid = bool(report.get("valid"))
        return {
            "status": "HEALTHY" if valid else "BLOCKED",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "verification_mode": report.get("verification_mode"),
            "audit_integrity_valid": valid,
            "sensitive_blockchain_writes_allowed": valid,
            "anchor_root": report.get("anchor_root"),
            "sequence": (report.get("signed_head") or {}).get("sequence"),
            "head_hash": (report.get("signed_head") or {}).get("head_hash"),
            "active_key_id": report.get("active_key_id"),
            "rotation_count": report.get("rotation_count"),
            "checks": report.get("checks", {}),
            "errors": report.get("errors", []),
            "warnings": report.get("warnings", []),
        }
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "verification_mode": "READ_ONLY_PUBLIC_KEY_ONLY",
            "audit_integrity_valid": False,
            "sensitive_blockchain_writes_allowed": False,
            "anchor_root": str(anchor_root) if anchor_root is not None else None,
            "checks": {},
            "errors": [{"code": "AUDIT_STATUS_UNAVAILABLE", "error_type": type(exc).__name__}],
            "warnings": [],
        }
