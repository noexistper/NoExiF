"""Independent, read-only verification for NoExiF blockchain audit trust data."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app import audit_trust_anchor as trust
from app.blockchain_transaction_registry import verify_transaction_audit


def _sha256(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_blockchain_audit_bundle(anchor_root: str | Path) -> dict[str, Any]:
    """Verify registry, signed head and full key-rotation chain without writing.

    The verifier never loads or unprotects the private key. It only reads public
    trust material, the signed head and the transaction registry.
    """
    root = Path(anchor_root).expanduser().resolve()
    required = {
        "signed_head": root / "blockchain_transactions.audit_head.json",
        "active_public_key": root / trust._BLOCKCHAIN_HEAD_PUBLIC,
    }
    optional = {
        "registry": root / "blockchain_transactions.json",
        "keyring": root / trust._BLOCKCHAIN_HEAD_KEYRING,
    }
    missing = [name for name, path in required.items() if not path.is_file() or path.is_symlink()]
    base: dict[str, Any] = {
        "format": "NOEXIF_BLOCKCHAIN_AUDIT_VERIFICATION_REPORT",
        "version": 1,
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "verification_mode": "READ_ONLY_PUBLIC_KEY_ONLY",
        "anchor_root": str(root),
        "valid": False,
        "checks": {},
        "errors": [],
        "warnings": [],
    }
    if missing:
        base["errors"].append({"code": "REQUIRED_TRUST_FILE_MISSING", "files": missing})
        base["checks"]["required_files_present"] = False
        return base
    base["checks"]["required_files_present"] = True

    try:
        public_raw = required["active_public_key"].read_bytes()
        active_key_id = trust._public_key_id(public_raw)
        keyring = trust._load_keyring(root)
        trusted = trust._trusted_key_map(root)
        # Before the first rotation, the keyring is intentionally absent. The
        # application verifies the signed head directly against the active key.
        no_rotation_history = not (root / trust._BLOCKCHAIN_HEAD_KEYRING).is_file()
        active_trusted = (
            trusted.get(active_key_id) == public_raw
            if not no_rotation_history
            else True
        )
        base["checks"]["rotation_chain_valid"] = True
        base["checks"]["active_key_is_authorised"] = active_trusted
        base["active_key_id"] = active_key_id
        base["trusted_key_count"] = len(trusted) if not no_rotation_history else 1
        base["rotation_count"] = len(keyring["rotations"])
        if no_rotation_history:
            base["warnings"].append({
                "code": "NO_KEY_ROTATIONS_RECORDED",
                "message": "No keyring exists; the active public key is used as the pre-rotation trust root.",
            })
        if not active_trusted:
            base["errors"].append({"code": "ACTIVE_KEY_NOT_IN_TRUST_CHAIN"})

        envelope = json.loads(required["signed_head"].read_text(encoding="utf-8"))
        head_signature_valid = trust.verify_blockchain_audit_head(root, envelope)
        base["checks"]["signed_head_signature_valid"] = bool(head_signature_valid)
        if not head_signature_valid:
            base["errors"].append({"code": "SIGNED_HEAD_SIGNATURE_INVALID"})
        else:
            base["signed_head"] = {
                "sequence": envelope.get("sequence"),
                "head_hash": envelope.get("head_hash"),
                "signing_key_id": envelope.get("public_key_sha256"),
                "updated_at": envelope.get("updated_at"),
            }

        registry_present = optional["registry"].is_file() and not optional["registry"].is_symlink()
        registry_result = verify_transaction_audit(root)
        base["checks"]["registry_and_anchor_valid"] = bool(registry_result.get("valid"))
        base["checks"]["registry_storage_valid"] = bool(registry_present or registry_result.get("valid"))
        if not registry_present and registry_result.get("valid"):
            base["warnings"].append({
                "code": "EMPTY_REGISTRY_IMPLICIT",
                "message": "No registry file exists; the signed sequence-zero audit head verifies an empty registry baseline.",
            })
        base["registry_verification"] = registry_result
        if not registry_result.get("valid"):
            base["errors"].append({
                "code": registry_result.get("reason") or "REGISTRY_VERIFICATION_FAILED",
                "details": registry_result,
            })
        base["file_sha256"] = {
            **{name: _sha256(path) for name, path in required.items()},
            **{name: _sha256(path) for name, path in optional.items()},
        }
        base["valid"] = not base["errors"] and all(base["checks"].values())
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        base["errors"].append({"code": "VERIFICATION_ERROR", "message": str(exc)})
    except Exception as exc:  # fail closed for malformed cryptographic material
        base["errors"].append({"code": "VERIFICATION_ERROR", "message": type(exc).__name__})
    return base
