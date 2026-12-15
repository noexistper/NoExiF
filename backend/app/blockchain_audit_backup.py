"""Verified backup and fail-closed restore for the blockchain audit trust bundle.

The signing private key is exported only as its existing DPAPI-protected blob.
A backup is intended for restore under the same Windows user/DPAPI context.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app import audit_trust_anchor as trust
from app.blockchain_transaction_registry import verify_transaction_audit

_FORMAT = "NOEXIF_BLOCKCHAIN_AUDIT_BACKUP"
_VERSION = 1
_FILES = (
    trust._BLOCKCHAIN_HEAD_PRIVATE,
    trust._BLOCKCHAIN_HEAD_PUBLIC,
    trust._BLOCKCHAIN_HEAD_KEYRING,
    "blockchain_transactions.audit_head.json",
    "blockchain_transactions.json",
)
_MANIFEST = "manifest.json"


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _active_private(root: Path):
    return trust._load_or_create_blockchain_head_key(root, create=False)


def create_blockchain_audit_backup(anchor_root: Path | str, backup_path: Path | str) -> dict:
    """Create a signed archive only after the live audit registry verifies."""
    root, destination = Path(anchor_root), Path(backup_path)
    verification = verify_transaction_audit(root)
    if not verification.get("valid"):
        raise ValueError("BLOCKCHAIN_AUDIT_VERIFICATION_FAILED: backup refused.")
    required = (trust._BLOCKCHAIN_HEAD_PRIVATE, trust._BLOCKCHAIN_HEAD_PUBLIC,
                trust._BLOCKCHAIN_HEAD_KEYRING, "blockchain_transactions.audit_head.json")
    missing = [name for name in required if not (root / name).is_file()]
    if missing:
        raise ValueError("BLOCKCHAIN_AUDIT_TRUST_BUNDLE_INCOMPLETE: " + ", ".join(missing))
    private = _active_private(root)
    public = trust._blockchain_head_public_bytes(private)
    key_id = trust._public_key_id(public)
    if (root / trust._BLOCKCHAIN_HEAD_PUBLIC).read_bytes() != public:
        raise ValueError("BLOCKCHAIN_AUDIT_ACTIVE_KEY_MISMATCH")
    keyring_path = root / trust._BLOCKCHAIN_HEAD_KEYRING
    if not keyring_path.exists():
        # Establish the current identity as the explicit trust root for backup verification.
        keyring = {"format": "NOEXIF_BLOCKCHAIN_AUDIT_KEYRING", "version": 1,
                   "root_key_id": key_id,
                   "keys": [{"key_id": key_id, "public_key": public.hex()}],
                   "rotations": []}
        trust._atomic_write(keyring_path, _canonical(keyring) + b"\n")
    else:
        trusted = trust._trusted_key_map(root)
        if trusted.get(key_id) != public:
            raise ValueError("BLOCKCHAIN_AUDIT_ACTIVE_KEY_NOT_TRUSTED")

    contents = {}
    for name in _FILES:
        path = root / name
        if path.is_file() and not path.is_symlink():
            contents[name] = path.read_bytes()
    if "blockchain_transactions.json" not in contents:
        raise ValueError("BLOCKCHAIN_TRANSACTION_REGISTRY_MISSING")
    manifest_payload = {
        "format": _FORMAT, "version": _VERSION,
        "created_at": trust.datetime.now(trust.timezone.utc).isoformat(),
        "active_key_id": key_id,
        "files": {name: _sha(data) for name, data in sorted(contents.items())},
        "dpapi_scope": "CurrentUser; restore requires the same Windows user context",
    }
    manifest = {"payload": manifest_payload,
                "signature_algorithm": "Ed25519",
                "signature": private.sign(_canonical(manifest_payload)).hex()}
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".noexif-audit-backup-", suffix=".tmp", dir=destination.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(temp_name, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(_MANIFEST, _canonical(manifest) + b"\n")
            for name, data in contents.items():
                archive.writestr("trust/" + name, data)
        os.replace(temp_name, destination)
    except Exception:
        Path(temp_name).unlink(missing_ok=True)
        raise
    return {"created": True, "backup_path": str(destination),
            "files_backed_up": sorted(contents), "active_key_id": key_id,
            "signature_algorithm": "Ed25519", "audit_valid": True,
            "private_key_export": "DPAPI-protected blob only"}


def _read_and_verify_backup(backup_path: Path) -> tuple[dict, dict[str, bytes]]:
    try:
        with zipfile.ZipFile(backup_path, "r") as archive:
            names = archive.namelist()
            if len(names) != len(set(names)) or any(name.startswith("/") or ".." in Path(name).parts for name in names):
                raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_PATH_INVALID")
            if _MANIFEST not in names:
                raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_MANIFEST_MISSING")
            manifest = json.loads(archive.read(_MANIFEST))
            payload = manifest.get("payload")
            if (not isinstance(payload, dict) or payload.get("format") != _FORMAT
                    or payload.get("version") != _VERSION or manifest.get("signature_algorithm") != "Ed25519"):
                raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_MANIFEST_INVALID")
            contents = {}
            for name in names:
                if name == _MANIFEST:
                    continue
                if not name.startswith("trust/"):
                    raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_ENTRY_INVALID")
                relative = name[len("trust/"):]
                if relative not in _FILES:
                    raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_ENTRY_INVALID")
                contents[relative] = archive.read(name)
    except (zipfile.BadZipFile, OSError, json.JSONDecodeError) as exc:
        raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_UNREADABLE") from exc

    hashes = payload.get("files")
    if not isinstance(hashes, dict) or set(hashes) != set(contents):
        raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_FILE_SET_INVALID")
    for name, data in contents.items():
        if hashes.get(name) != _sha(data):
            raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_CHECKSUM_INVALID: " + name)

    required = (trust._BLOCKCHAIN_HEAD_PRIVATE, trust._BLOCKCHAIN_HEAD_PUBLIC,
                trust._BLOCKCHAIN_HEAD_KEYRING, "blockchain_transactions.audit_head.json",
                "blockchain_transactions.json")
    if any(name not in contents for name in required):
        raise ValueError("BLOCKCHAIN_AUDIT_TRUST_BUNDLE_INCOMPLETE")
    public = contents[trust._BLOCKCHAIN_HEAD_PUBLIC]
    key_id = trust._public_key_id(public)
    if payload.get("active_key_id") != key_id:
        raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_ACTIVE_KEY_MISMATCH")

    # Verify authorisation chain from its root to the active public key.
    with tempfile.TemporaryDirectory(prefix="noexif-backup-verify-") as temp:
        temp_root = Path(temp)
        (temp_root / trust._BLOCKCHAIN_HEAD_KEYRING).write_bytes(contents[trust._BLOCKCHAIN_HEAD_KEYRING])
        (temp_root / trust._BLOCKCHAIN_HEAD_PUBLIC).write_bytes(public)
        trusted = trust._trusted_key_map(temp_root)
        if key_id not in trusted or trusted[key_id] != public:
            raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_KEY_NOT_TRUSTED")
        try:
            Ed25519PublicKey.from_public_bytes(trusted[key_id]).verify(
                bytes.fromhex(manifest["signature"]), _canonical(payload))
        except Exception as exc:
            raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_SIGNATURE_INVALID") from exc
        head = json.loads(contents["blockchain_transactions.audit_head.json"])
        if not trust.verify_blockchain_audit_head(temp_root, head):
            raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_HEAD_SIGNATURE_INVALID")
        # Verify registry hash-chain and sidecar consistency without writing to the backup.
        (temp_root / "blockchain_transactions.json").write_bytes(contents["blockchain_transactions.json"])
        (temp_root / "blockchain_transactions.audit_head.json").write_bytes(contents["blockchain_transactions.audit_head.json"])
        audit = verify_transaction_audit(temp_root)
        if not audit.get("valid"):
            raise ValueError("BLOCKCHAIN_AUDIT_BACKUP_REGISTRY_INVALID")
    return payload, contents


def verify_blockchain_audit_backup(backup_path: Path | str) -> dict:
    payload, contents = _read_and_verify_backup(Path(backup_path))
    return {"valid": True, "created_at": payload["created_at"],
            "active_key_id": payload["active_key_id"], "files_verified": len(contents),
            "dpapi_scope": payload["dpapi_scope"],
            "note": "The protected private key can be restored only where its DPAPI CurrentUser context is available."}


def restore_blockchain_audit_backup(backup_path: Path | str, anchor_root: Path | str) -> dict:
    """Restore only into an empty destination; never overwrite an existing identity."""
    payload, contents = _read_and_verify_backup(Path(backup_path))
    root = Path(anchor_root)
    root.mkdir(parents=True, exist_ok=True)
    present = [name for name in _FILES if (root / name).exists()]
    if present:
        raise ValueError("BLOCKCHAIN_AUDIT_RESTORE_DESTINATION_NOT_EMPTY: refusing to overwrite existing trust data.")
    # Confirm DPAPI blob is usable before writing any files.
    raw_private = trust._dpapi_transform(contents[trust._BLOCKCHAIN_HEAD_PRIVATE], protect=False)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    restored_key = Ed25519PrivateKey.from_private_bytes(raw_private)
    if trust._blockchain_head_public_bytes(restored_key) != contents[trust._BLOCKCHAIN_HEAD_PUBLIC]:
        raise ValueError("BLOCKCHAIN_AUDIT_RESTORE_PRIVATE_KEY_MISMATCH")
    written = []
    try:
        for name, data in contents.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            trust._atomic_write(target, data)
            written.append(target)
        verification = verify_transaction_audit(root)
        if not verification.get("valid"):
            raise ValueError("BLOCKCHAIN_AUDIT_RESTORE_POSTCHECK_FAILED")
    except Exception:
        for target in reversed(written):
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    return {"restored": True, "files_restored": len(written),
            "active_key_id": payload["active_key_id"], "audit_valid": True,
            "destination": str(root)}
