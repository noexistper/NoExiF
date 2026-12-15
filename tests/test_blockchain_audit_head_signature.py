import json

import pytest

from app import audit_trust_anchor
from app.blockchain_transaction_registry import (
    _audit_anchor_path,
    initialize_signed_transaction_audit_anchor,
    initialize_transaction_audit_anchor,
    upsert_transaction,
    verify_transaction_audit,
)


@pytest.fixture
def root(tmp_path, monkeypatch):
    # Unit tests exercise signing and verification while replacing only the
    # Windows DPAPI boundary with an identity transform.
    monkeypatch.setattr(
        audit_trust_anchor,
        "_dpapi_transform",
        lambda value, *, protect: value,
    )
    return tmp_path


def test_explicit_initialization_creates_separate_signed_identity(root):
    result = initialize_transaction_audit_anchor(root)

    assert result["initialized"] is True
    assert (root / "blockchain_audit_head_private.dpapi").is_file()
    assert (root / "blockchain_audit_head_public.ed25519").is_file()
    assert not (root / "private_key.dpapi").exists()
    assert not (root / "public_key.ed25519").exists()
    assert verify_transaction_audit(root)["valid"] is True


def test_existing_stage65_anchor_requires_explicit_signed_migration(root):
    initialize_transaction_audit_anchor(root)
    anchor_path = _audit_anchor_path(root)
    envelope = json.loads(anchor_path.read_text(encoding="utf-8"))
    # Simulate an unsigned Stage 6.5 sidecar with the same baseline.
    envelope = {
        "format": "NOEXIF_BLOCKCHAIN_AUDIT_HEAD",
        "version": 1,
        "sequence": envelope["sequence"],
        "head_hash": envelope["head_hash"],
        "updated_at": envelope["updated_at"],
    }
    anchor_path.write_text(json.dumps(envelope), encoding="utf-8")

    assert verify_transaction_audit(root)["reason"] == "SIGNED_AUDIT_HEAD_NOT_INITIALIZED"
    migrated = initialize_signed_transaction_audit_anchor(root)
    assert migrated["initialized"] is True
    assert verify_transaction_audit(root)["valid"] is True


def test_signature_tampering_is_rejected(root):
    initialize_transaction_audit_anchor(root)
    anchor_path = _audit_anchor_path(root)
    envelope = json.loads(anchor_path.read_text(encoding="utf-8"))
    envelope["head_hash"] = "f" * 64
    anchor_path.write_text(json.dumps(envelope), encoding="utf-8")

    result = verify_transaction_audit(root)
    assert result["valid"] is False
    assert result["reason"] == "BLOCKCHAIN_AUDIT_HEAD_SIGNATURE_INVALID"


def test_signed_head_advances_after_audited_write(root):
    initialize_transaction_audit_anchor(root)
    upsert_transaction(root, {
        "transaction_hash": "0x" + "1" * 64,
        "checkpoint_id": "ACP-1234567890ABCDEF",
        "chain_id": 84532,
        "status": "PENDING",
    })

    result = verify_transaction_audit(root)
    assert result["valid"] is True
    assert result["entries_checked"] == 1
    assert result["anchored_sequence"] == 1


def test_missing_private_key_never_replaces_existing_public_identity(root):
    initialize_transaction_audit_anchor(root)
    private_path = root / "blockchain_audit_head_private.dpapi"
    public_path = root / "blockchain_audit_head_public.ed25519"
    original_public = public_path.read_bytes()
    private_path.unlink()

    with pytest.raises(ValueError, match="BLOCKCHAIN_AUDIT_PRIVATE_KEY_MISSING"):
        audit_trust_anchor.sign_blockchain_audit_head(
            root, sequence=0, head_hash="0" * 64,
            updated_at="2026-12-13T00:00:00+00:00", create_key=True,
        )
    assert public_path.read_bytes() == original_public


def test_registry_write_requires_explicit_signed_initialization(root):
    with pytest.raises(ValueError, match="SIGNED_AUDIT_HEAD_NOT_INITIALIZED"):
        upsert_transaction(root, {
            "transaction_hash": "0x" + "2" * 64,
            "checkpoint_id": "ACP-1234567890ABCDEF",
            "chain_id": 84532,
            "status": "PENDING",
        })
    assert not (root / "blockchain_transactions.json").exists()
