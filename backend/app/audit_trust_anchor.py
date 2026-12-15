"""Ed25519-signed local audit checkpoints for NoExiF (Windows DPAPI key storage)."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

VERSION = "1.0.0"
APP_DIR_NAME = "NoExiF"
ANCHOR_DIR_NAME = "TrustAnchor"


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _default_anchor_root() -> Path:
    if os.name != "nt":
        raise OSError("The NoExiF trust anchor currently requires Windows DPAPI.")
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise OSError("LOCALAPPDATA is unavailable for the current Windows account.")
    return Path(local_app_data) / APP_DIR_NAME / ANCHOR_DIR_NAME


def _dpapi_transform(data: bytes, *, protect: bool) -> bytes:
    """Protect/unprotect bytes using Windows DPAPI CurrentUser scope."""
    if os.name != "nt":
        raise OSError("Windows DPAPI is available only on Windows.")

    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    def make_blob(raw: bytes):
        buffer = ctypes.create_string_buffer(raw, len(raw))
        blob = DATA_BLOB(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
        return blob, buffer

    source_blob, source_buffer = make_blob(data)
    output_blob = DATA_BLOB()
    description = wintypes.LPWSTR()

    if protect:
        ok = crypt32.CryptProtectData(
            ctypes.byref(source_blob), None, None, None, None, 0x1,
            ctypes.byref(output_blob),
        )
    else:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(source_blob), ctypes.byref(description), None, None, None, 0x1,
            ctypes.byref(output_blob),
        )
    if not ok:
        raise OSError(ctypes.get_last_error(), "Windows DPAPI operation failed")
    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        if output_blob.pbData:
            kernel32.LocalFree(output_blob.pbData)
        _ = source_buffer


def _load_or_create_private_key(anchor_root: Path) -> Ed25519PrivateKey:
    anchor_root.mkdir(parents=True, exist_ok=True)
    private_path = anchor_root / "private_key.dpapi"
    public_path = anchor_root / "public_key.ed25519"

    if private_path.exists():
        encrypted = private_path.read_bytes()
        raw_private = _dpapi_transform(encrypted, protect=False)
        private_key = Ed25519PrivateKey.from_private_bytes(raw_private)
        expected_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if not public_path.exists() or public_path.read_bytes() != expected_public:
            raise ValueError("Trust-anchor public key is missing or does not match the protected private key.")
        return private_key

    if public_path.exists():
        raise ValueError("Trust-anchor public key exists but the protected private key is missing; refusing to replace the identity.")

    private_key = Ed25519PrivateKey.generate()
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    encrypted = _dpapi_transform(raw_private, protect=True)
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    _atomic_write(private_path, encrypted)
    _atomic_write(public_path, public_raw)
    return private_key


def _atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    try:
        with temporary.open("xb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def _read_case_state(case_dir: Path) -> dict:
    case_dir = Path(case_dir).resolve(strict=True)
    case_file = case_dir / "Case_Information" / "case.json"
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    if not case_file.is_file() or not audit_file.is_file():
        raise ValueError("Case information or audit log is missing.")

    case_info = json.loads(case_file.read_text(encoding="utf-8"))
    case_number = case_info.get("case_number")
    if not isinstance(case_number, str) or not case_number.startswith("NOEXIF-"):
        raise ValueError("Case number is missing or invalid.")

    events = []
    previous_hash = None
    for line_number, raw_line in enumerate(audit_file.read_text(encoding="utf-8").splitlines(), 1):
        if not raw_line.strip():
            continue
        event = json.loads(raw_line)
        if not isinstance(event, dict):
            raise ValueError(f"Audit event on line {line_number} is not an object.")
        supplied_hash = event.get("event_hash")
        body = {key: value for key, value in event.items() if key != "event_hash"}
        calculated = _sha256_bytes(_canonical_bytes(body))
        if not isinstance(supplied_hash, str) or supplied_hash.lower() != calculated:
            raise ValueError(f"Audit event hash is invalid on line {line_number}.")
        if event.get("previous_event_hash") != previous_hash:
            raise ValueError(f"Audit chain link is invalid on line {line_number}.")
        previous_hash = supplied_hash
        events.append(event)

    if not registry_file.is_file():
        registry = []
        registry_present = False
    else:
        registry = json.loads(registry_file.read_text(encoding="utf-8"))
        if not isinstance(registry, list) or any(not isinstance(item, dict) for item in registry):
            raise ValueError("Evidence registry must be a list of objects.")
        registry_present = True

    return {
        "case_number": case_number,
        "event_count": len(events),
        "last_event_hash": previous_hash,
        "registry_present": registry_present,
        "registry_count": len(registry),
        "registry_sha256": _sha256_bytes(_canonical_bytes(registry)),
    }


def create_audit_checkpoint(
    case_dir: Path | str,
    investigator: str = "Unassigned",
    *,
    anchor_root: Path | str | None = None,
) -> dict:
    """Sign the current validated audit-chain and evidence-registry state."""
    if not isinstance(investigator, str) or not investigator.strip():
        raise ValueError("Investigator must be a non-empty string.")
    root = Path(anchor_root) if anchor_root is not None else _default_anchor_root()
    state = _read_case_state(Path(case_dir))
    checkpoint_id = "ACP-" + uuid.uuid4().hex[:16].upper()
    created_at = datetime.now(timezone.utc).isoformat()
    if os.environ.get("NOEXIF_CHECKPOINT_SIGNING_MODE", "").strip().lower() == "broker":
        # The DPAPI private key remains in the Windows account that owns it.
        # Only the signature and public-key fingerprint cross the loopback bridge.
        from app.checkpoint_signing_bridge import request_signature
        signed = request_signature(
            case_dir=Path(case_dir),
            investigator=investigator.strip(),
            checkpoint_id=checkpoint_id,
            created_at=created_at,
        )
        payload = signed.get("payload")
        signature = bytes.fromhex(signed.get("signature", ""))
        public_raw = bytes.fromhex(signed.get("public_key", ""))
        if not isinstance(payload, dict) or payload != {
            "format": "NOEXIF_AUDIT_CHECKPOINT",
            "version": VERSION,
            "checkpoint_id": checkpoint_id,
            "created_at": created_at,
            "investigator": investigator.strip(),
            **state,
        }:
            raise ValueError("Signing broker returned a payload that does not match the current case state.")
        if len(public_raw) != 32 or len(signature) != 64:
            raise ValueError("Signing broker returned an invalid Ed25519 signature envelope.")
        trusted_public_path = root / "public_key.ed25519"
        if not trusted_public_path.is_file() or trusted_public_path.read_bytes() != public_raw:
            raise ValueError("Signing broker public key does not match this account's pinned checkpoint trust anchor.")
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, _canonical_bytes(payload))
        fingerprint = _sha256_bytes(public_raw)
        if signed.get("public_key_sha256") != fingerprint:
            raise ValueError("Signing broker public-key fingerprint is invalid.")
    else:
        private_key = _load_or_create_private_key(root)
        payload = {
            "format": "NOEXIF_AUDIT_CHECKPOINT",
            "version": VERSION,
            "checkpoint_id": checkpoint_id,
            "created_at": created_at,
            "investigator": investigator.strip(),
            **state,
        }
        signature = private_key.sign(_canonical_bytes(payload))
        public_raw = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    checkpoint = {
        "payload": payload,
        "signature_algorithm": "Ed25519",
        "public_key_sha256": _sha256_bytes(public_raw),
        "signature": signature.hex(),
    }
    checkpoint_dir = root / "checkpoints" / state["case_number"]
    checkpoint_path = checkpoint_dir / f"{checkpoint_id}.json"
    _atomic_write(checkpoint_path, _canonical_bytes(checkpoint) + b"\n")
    return {
        "status": "SIGNED",
        "checkpoint_id": checkpoint_id,
        "case_number": state["case_number"],
        "event_count": state["event_count"],
        "last_event_hash": state["last_event_hash"],
        "registry_sha256": state["registry_sha256"],
        "checkpoint_path": str(checkpoint_path),
        "public_key_path": str(root / "public_key.ed25519"),
        "signature_algorithm": "Ed25519",
        "important_note": "The checkpoint is stored outside the case folder, but remains on this computer until separately backed up.",
    }


def list_audit_checkpoints(
    case_number: str,
    *,
    anchor_root: Path | str | None = None,
) -> dict:
    """List checkpoint metadata for one case without treating it as verified."""
    if not isinstance(case_number, str) or not __import__("re").fullmatch(r"NOEXIF-\d{4}-\d{4}", case_number):
        raise ValueError("Invalid case number.")

    root = Path(anchor_root) if anchor_root is not None else _default_anchor_root()
    checkpoint_dir = root / "checkpoints" / case_number
    if not checkpoint_dir.is_dir():
        return {"case_number": case_number, "total": 0, "checkpoints": []}

    items = []
    for checkpoint_path in checkpoint_dir.glob("ACP-*.json"):
        if not checkpoint_path.is_file() or checkpoint_path.is_symlink():
            continue
        try:
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            payload = checkpoint.get("payload")
            if not isinstance(payload, dict):
                continue
            checkpoint_id = payload.get("checkpoint_id")
            if checkpoint_id != checkpoint_path.stem:
                continue
            if payload.get("case_number") != case_number:
                continue
            items.append({
                "checkpoint_id": checkpoint_id,
                "created_at": payload.get("created_at"),
                "investigator": payload.get("investigator"),
                "event_count": payload.get("event_count"),
                "last_event_hash": payload.get("last_event_hash"),
                "registry_sha256": payload.get("registry_sha256"),
                "signature_algorithm": checkpoint.get("signature_algorithm"),
                "verification_status": "NOT_VERIFIED",
            })
        except (OSError, json.JSONDecodeError, AttributeError):
            continue

    items.sort(key=lambda item: (str(item.get("created_at") or ""), item["checkpoint_id"]), reverse=True)
    return {"case_number": case_number, "total": len(items), "checkpoints": items}


def verify_audit_checkpoint(
    case_dir: Path | str,
    checkpoint_id: str | None = None,
    *,
    anchor_root: Path | str | None = None,
) -> dict:
    """Verify checkpoint signature and compare it with the current case state."""
    root = Path(anchor_root) if anchor_root is not None else _default_anchor_root()
    state = _read_case_state(Path(case_dir))
    public_path = root / "public_key.ed25519"
    case_checkpoint_dir = root / "checkpoints" / state["case_number"]
    if not public_path.is_file():
        return {"status": "ANCHOR_MISSING", "case_number": state["case_number"], "message": "Trusted public key is missing."}
    if checkpoint_id is None:
        candidates = []
        if case_checkpoint_dir.is_dir():
            for candidate in case_checkpoint_dir.glob("ACP-*.json"):
                if not candidate.is_file() or candidate.is_symlink():
                    continue
                try:
                    candidate_data = json.loads(candidate.read_text(encoding="utf-8"))
                    candidate_payload = candidate_data.get("payload", {})
                    if (
                        isinstance(candidate_payload, dict)
                        and candidate_payload.get("checkpoint_id") == candidate.stem
                        and candidate_payload.get("case_number") == state["case_number"]
                    ):
                        candidates.append((str(candidate_payload.get("created_at") or ""), candidate))
                except (OSError, json.JSONDecodeError, AttributeError):
                    continue
        if not candidates:
            return {"status": "CHECKPOINT_MISSING", "case_number": state["case_number"], "message": "No signed checkpoint exists for this case."}
        checkpoint_path = max(candidates, key=lambda item: (item[0], item[1].name))[1]
    else:
        if not isinstance(checkpoint_id, str) or not checkpoint_id.startswith("ACP-") or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-" for ch in checkpoint_id):
            raise ValueError("Invalid checkpoint ID.")
        checkpoint_path = case_checkpoint_dir / f"{checkpoint_id}.json"
    if not checkpoint_path.is_file():
        return {"status": "CHECKPOINT_MISSING", "case_number": state["case_number"], "checkpoint_id": checkpoint_id}

    try:
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        payload = checkpoint["payload"]
        signature = bytes.fromhex(checkpoint["signature"])
        public_raw = public_path.read_bytes()
        if checkpoint.get("signature_algorithm") != "Ed25519":
            raise ValueError("Unsupported signature algorithm.")
        if _sha256_bytes(public_raw) != checkpoint.get("public_key_sha256"):
            raise ValueError("Checkpoint public-key fingerprint does not match the local trust anchor.")
        public_key = Ed25519PublicKey.from_public_bytes(public_raw)
        public_key.verify(signature, _canonical_bytes(payload))
    except Exception as error:
        return {
            "status": "SIGNATURE_INVALID",
            "case_number": state["case_number"],
            "checkpoint_id": checkpoint_id or checkpoint_path.stem,
            "message": str(error) or "Checkpoint signature verification failed.",
        }

    expected = {key: payload.get(key) for key in state}
    differences = {
        key: {"checkpoint": expected[key], "current": state[key]}
        for key in state
        if expected[key] != state[key]
    }
    return {
        "status": "VALID" if not differences else "STATE_MISMATCH",
        "case_number": state["case_number"],
        "checkpoint_id": payload.get("checkpoint_id"),
        "signature_valid": True,
        "checkpoint_created_at": payload.get("created_at"),
        "checkpoint_event_count": payload.get("event_count"),
        "current_event_count": state["event_count"],
        "differences": differences,
        "important_note": "A valid signature proves this checkpoint was signed by the corresponding private key. Same-account compromise, local checkpoint deletion/rollback, or loss of the machine is not fully addressed without external backup or hardware-backed key protection.",
    }


# Stage 6.6: independent signing identity for the blockchain transaction audit head.
_BLOCKCHAIN_HEAD_PRIVATE = "blockchain_audit_head_private.dpapi"
_BLOCKCHAIN_HEAD_PUBLIC = "blockchain_audit_head_public.ed25519"
_BLOCKCHAIN_HEAD_FORMAT = "NOEXIF_BLOCKCHAIN_AUDIT_HEAD_SIGNATURE"


def _blockchain_head_public_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _load_or_create_blockchain_head_key(
    anchor_root: Path, *, create: bool = False
) -> Ed25519PrivateKey:
    """Load the dedicated blockchain-head key; create it only on explicit request."""
    anchor_root = Path(anchor_root)
    private_path = anchor_root / _BLOCKCHAIN_HEAD_PRIVATE
    public_path = anchor_root / _BLOCKCHAIN_HEAD_PUBLIC

    if private_path.is_file():
        raw_private = _dpapi_transform(private_path.read_bytes(), protect=False)
        private_key = Ed25519PrivateKey.from_private_bytes(raw_private)
        expected_public = _blockchain_head_public_bytes(private_key)
        if public_path.exists():
            if public_path.read_bytes() != expected_public:
                raise ValueError("Blockchain audit-head public key does not match its protected private key.")
        else:
            # Safe repair: derive the missing public half from the existing private key.
            _atomic_write(public_path, expected_public)
        return private_key

    if public_path.exists():
        raise ValueError(
            "BLOCKCHAIN_AUDIT_PRIVATE_KEY_MISSING: public identity exists; refusing to replace it."
        )
    if not create:
        raise ValueError("BLOCKCHAIN_AUDIT_SIGNING_KEY_NOT_INITIALIZED.")

    anchor_root.mkdir(parents=True, exist_ok=True)
    private_key = Ed25519PrivateKey.generate()
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = _blockchain_head_public_bytes(private_key)
    # Persist public first. If DPAPI protection fails, remove this newly-created
    # public half so a retry cannot mistake a partial creation for an old identity.
    _atomic_write(public_path, public_raw)
    try:
        protected_private = _dpapi_transform(raw_private, protect=True)
        _atomic_write(private_path, protected_private)
    except Exception:
        try:
            public_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return private_key


def sign_blockchain_audit_head(
    anchor_root: Path | str, *, sequence: int, head_hash: str,
    updated_at: str, create_key: bool = False,
) -> dict:
    """Return a signed audit-head envelope using the dedicated DPAPI key."""
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
        raise ValueError("Blockchain audit-head sequence must be a non-negative integer.")
    if not isinstance(head_hash, str) or len(head_hash) != 64 or any(c not in "0123456789abcdef" for c in head_hash):
        raise ValueError("Blockchain audit-head hash must be a lowercase SHA-256 hex digest.")
    if not isinstance(updated_at, str) or not updated_at:
        raise ValueError("Blockchain audit-head timestamp is required.")

    root = Path(anchor_root)
    private_key = _load_or_create_blockchain_head_key(root, create=create_key)
    payload = {
        "format": _BLOCKCHAIN_HEAD_FORMAT,
        "version": 2,
        "sequence": sequence,
        "head_hash": head_hash,
        "updated_at": updated_at,
    }
    signature = private_key.sign(_canonical_bytes(payload))
    public_raw = _blockchain_head_public_bytes(private_key)
    return {
        **payload,
        "signature_algorithm": "Ed25519",
        "public_key_sha256": _sha256_bytes(public_raw),
        "signature": signature.hex(),
    }


_BLOCKCHAIN_HEAD_KEYRING = "blockchain_audit_head_keyring.json"
_BLOCKCHAIN_ROTATION_FORMAT = "NOEXIF_BLOCKCHAIN_AUDIT_KEY_ROTATION"


def _public_key_id(public_raw: bytes) -> str:
    return _sha256_bytes(public_raw)


def _load_keyring(anchor_root: Path) -> dict:
    path = anchor_root / _BLOCKCHAIN_HEAD_KEYRING
    if not path.is_file():
        return {"format": "NOEXIF_BLOCKCHAIN_AUDIT_KEYRING", "version": 1, "root_key_id": None, "keys": [], "rotations": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("format") != "NOEXIF_BLOCKCHAIN_AUDIT_KEYRING"
            or data.get("version") != 1 or not isinstance(data.get("keys"), list)
            or not isinstance(data.get("rotations"), list)):
        raise ValueError("BLOCKCHAIN_AUDIT_KEYRING_INVALID")
    return data


def _trusted_key_map(anchor_root: Path) -> dict[str, bytes]:
    """Return keys whose complete rotation authorisation chain reaches the original key."""
    keyring = _load_keyring(anchor_root)
    keys: dict[str, bytes] = {}
    for item in keyring["keys"]:
        if not isinstance(item, dict):
            raise ValueError("BLOCKCHAIN_AUDIT_KEYRING_INVALID")
        raw = bytes.fromhex(item.get("public_key", ""))
        key_id = _public_key_id(raw)
        if item.get("key_id") != key_id:
            raise ValueError("BLOCKCHAIN_AUDIT_KEYRING_INVALID")
        keys[key_id] = raw
    root_id = keyring.get("root_key_id")
    if root_id is None:
        return {}
    if root_id not in keys:
        raise ValueError("BLOCKCHAIN_AUDIT_KEYRING_INVALID")
    trusted = {root_id: keys[root_id]}
    for rotation in keyring["rotations"]:
        if not isinstance(rotation, dict) or rotation.get("format") != _BLOCKCHAIN_ROTATION_FORMAT:
            raise ValueError("BLOCKCHAIN_AUDIT_KEYRING_INVALID")
        old_id, new_id = rotation.get("old_key_id"), rotation.get("new_key_id")
        if old_id not in trusted or new_id not in keys:
            raise ValueError("BLOCKCHAIN_AUDIT_KEYRING_INVALID")
        payload = {k: rotation[k] for k in ("format", "old_key_id", "new_key_id", "rotated_at")}
        try:
            Ed25519PublicKey.from_public_bytes(trusted[old_id]).verify(
                bytes.fromhex(rotation["signature"]), _canonical_bytes(payload)
            )
        except Exception as exc:
            raise ValueError("BLOCKCHAIN_AUDIT_KEY_ROTATION_SIGNATURE_INVALID") from exc
        trusted[new_id] = keys[new_id]
    return trusted


def verify_blockchain_audit_head(anchor_root: Path | str, envelope: dict) -> bool:
    """Verify a signed head using the active key or a historically authorised key."""
    if not isinstance(envelope, dict):
        return False
    root = Path(anchor_root)
    public_path = root / _BLOCKCHAIN_HEAD_PUBLIC
    if not public_path.is_file():
        return False
    try:
        active_raw = public_path.read_bytes()
        trusted = _trusted_key_map(root)
        # Before Stage 6.7, the active public key itself is the only available trust key.
        if not trusted:
            trusted = {_public_key_id(active_raw): active_raw}
        key_id = envelope.get("public_key_sha256")
        public_raw = trusted.get(key_id)
        if public_raw is None:
            return False
        if envelope.get("format") != _BLOCKCHAIN_HEAD_FORMAT or envelope.get("version") != 2:
            return False
        if envelope.get("signature_algorithm") != "Ed25519":
            return False
        payload = {"format": envelope["format"], "version": envelope["version"],
                   "sequence": envelope["sequence"], "head_hash": envelope["head_hash"],
                   "updated_at": envelope["updated_at"]}
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            bytes.fromhex(envelope["signature"]), _canonical_bytes(payload)
        )
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False
    except Exception:
        return False


def rotate_blockchain_audit_head_key(anchor_root: Path | str) -> dict:
    """Rotate the dedicated audit-head key after verifying the current signed head.

    The previous key signs an authorisation for the new public key. Historical
    signed heads remain verifiable through the append-only rotation chain.
    """
    from app.blockchain_transaction_registry import _read_audit_anchor, verify_transaction_audit

    root = Path(anchor_root)
    root.mkdir(parents=True, exist_ok=True)
    with __import__("contextlib").ExitStack() as _stack:
        # Registry operations use their own process lock; verification is read-only.
        verification = verify_transaction_audit(root)
        if not verification.get("valid"):
            raise ValueError("BLOCKCHAIN_AUDIT_VERIFICATION_FAILED: key rotation refused.")
        current_anchor = _read_audit_anchor(root)
        if not current_anchor or current_anchor.get("version") != 2:
            raise ValueError("SIGNED_AUDIT_HEAD_NOT_INITIALIZED")
        old_private = _load_or_create_blockchain_head_key(root, create=False)
        old_public = _blockchain_head_public_bytes(old_private)
        old_id = _public_key_id(old_public)
        keyring = _load_keyring(root)
        if keyring["root_key_id"] is None:
            keyring["root_key_id"] = old_id
            keyring["keys"].append({"key_id": old_id, "public_key": old_public.hex()})
        trusted = _trusted_key_map(root) if (root / _BLOCKCHAIN_HEAD_KEYRING).exists() else {}
        if trusted and old_id not in trusted:
            raise ValueError("BLOCKCHAIN_AUDIT_ACTIVE_KEY_NOT_TRUSTED")

        new_private = Ed25519PrivateKey.generate()
        new_public = _blockchain_head_public_bytes(new_private)
        new_id = _public_key_id(new_public)
        rotated_at = datetime.now(timezone.utc).isoformat()
        payload = {"format": _BLOCKCHAIN_ROTATION_FORMAT, "old_key_id": old_id,
                   "new_key_id": new_id, "rotated_at": rotated_at}
        rotation = {**payload, "signature": old_private.sign(_canonical_bytes(payload)).hex()}
        keyring["keys"].append({"key_id": new_id, "public_key": new_public.hex()})
        keyring["rotations"].append(rotation)
        _atomic_write(root / _BLOCKCHAIN_HEAD_KEYRING, _canonical_bytes(keyring) + b"\n")

        raw_private = new_private.private_bytes(encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw, encryption_algorithm=serialization.NoEncryption())
        protected_private = _dpapi_transform(raw_private, protect=True)
        # Write both replacements via temporary files before replacing either live file.
        private_tmp = root / (_BLOCKCHAIN_HEAD_PRIVATE + ".rotation-tmp")
        public_tmp = root / (_BLOCKCHAIN_HEAD_PUBLIC + ".rotation-tmp")
        _atomic_write(private_tmp, protected_private)
        _atomic_write(public_tmp, new_public)
        old_private_bytes, old_public_bytes = (root / _BLOCKCHAIN_HEAD_PRIVATE).read_bytes(), (root / _BLOCKCHAIN_HEAD_PUBLIC).read_bytes()
        try:
            os.replace(private_tmp, root / _BLOCKCHAIN_HEAD_PRIVATE)
            os.replace(public_tmp, root / _BLOCKCHAIN_HEAD_PUBLIC)
        except Exception:
            _atomic_write(root / _BLOCKCHAIN_HEAD_PRIVATE, old_private_bytes)
            _atomic_write(root / _BLOCKCHAIN_HEAD_PUBLIC, old_public_bytes)
            raise
        return {"rotated": True, "old_key_id": old_id, "new_key_id": new_id,
                "rotation_count": len(keyring["rotations"]),
                "anchored_sequence": current_anchor["sequence"],
                "historical_signatures_preserved": True}
