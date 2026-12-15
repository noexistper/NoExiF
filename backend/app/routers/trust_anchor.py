import hashlib
import os
from getpass import getuser
from pathlib import Path

from fastapi import APIRouter

from app import audit_trust_anchor
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

router = APIRouter(prefix="/trust-anchor", tags=["Trust Anchor"])

@router.get("/status")
def get_trust_anchor_status():
    """Read-only status check. Never creates or replaces signing keys."""

    try:
        root = audit_trust_anchor._default_anchor_root()
        private_path = root / "private_key.dpapi"
        public_path = root / "public_key.ed25519"

        result = {
            "status": "UNKNOWN",
            "windows_account": getuser(),
            "protection": "Windows DPAPI CurrentUser",
            "signature_algorithm": "Ed25519",
            "private_key_present": private_path.is_file(),
            "public_key_present": public_path.is_file(),
            "dpapi_access": "NOT_CHECKED",
            "identity_match": "NOT_CHECKED",
            "public_key_sha256": None,
        }

        if not private_path.is_file() and not public_path.is_file():
            result["status"] = "NOT_INITIALISED"
            return result

        if not private_path.is_file():
            result["status"] = "PRIVATE_KEY_MISSING"
            return result

        if not public_path.is_file():
            result["status"] = "PUBLIC_KEY_MISSING"
            return result

        public_raw = public_path.read_bytes()

        if len(public_raw) != 32:
            result["status"] = "INVALID_PUBLIC_KEY"
            return result

        result["public_key_sha256"] = hashlib.sha256(
            public_raw
        ).hexdigest().upper()

        encrypted = private_path.read_bytes()
        raw_private = audit_trust_anchor._dpapi_transform(
            encrypted, protect=False
        )

        private_key = Ed25519PrivateKey.from_private_bytes(raw_private)

        derived_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        result["dpapi_access"] = "AVAILABLE"
        result["identity_match"] = (
            "MATCH" if derived_public == public_raw else "MISMATCH"
        )

        result["status"] = (
            "HEALTHY"
            if derived_public == public_raw
            else "IDENTITY_MISMATCH"
        )

        return result

    except Exception as error:
        return {
            "status": "ERROR",
            "error_type": type(error).__name__,
            "message": str(error),
        }


@router.get("/blockchain-key/status")
def get_blockchain_audit_key_status():
    """Read-only status for the dedicated blockchain audit-head signing identity."""
    from app.blockchain_transaction_registry import verify_transaction_audit

    try:
        root = audit_trust_anchor._default_anchor_root()
        public_path = root / audit_trust_anchor._BLOCKCHAIN_HEAD_PUBLIC
        private_path = root / audit_trust_anchor._BLOCKCHAIN_HEAD_PRIVATE
        keyring = audit_trust_anchor._load_keyring(root)
        public_raw = public_path.read_bytes() if public_path.is_file() else b""
        return {
            "status": "HEALTHY" if public_raw and private_path.is_file() else "INCOMPLETE",
            "active_key_id": hashlib.sha256(public_raw).hexdigest() if public_raw else None,
            "private_key_present": private_path.is_file(),
            "public_key_present": public_path.is_file(),
            "rotation_count": len(keyring["rotations"]),
            "trusted_key_count": len(keyring["keys"]),
            "audit_verification": verify_transaction_audit(root),
        }
    except Exception as error:
        return {"status": "ERROR", "error_type": type(error).__name__, "message": str(error)}


@router.post("/blockchain-key/rotate")
def rotate_blockchain_audit_key():
    """Rotate the blockchain audit-head key only after a successful audit verification."""
    try:
        root = audit_trust_anchor._default_anchor_root()
        return audit_trust_anchor.rotate_blockchain_audit_head_key(root)
    except Exception as error:
        return {"rotated": False, "error_type": type(error).__name__, "message": str(error)}


@router.get("/blockchain-audit/status")
def get_blockchain_audit_lifecycle_status_api():
    """Return a fresh, read-only integrity decision for the blockchain audit trust."""
    from app.blockchain_audit_lifecycle import get_blockchain_audit_lifecycle_status

    return get_blockchain_audit_lifecycle_status()
