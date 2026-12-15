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
    monkeypatch.setattr(audit_trust_anchor, "_dpapi_transform", lambda value, *, protect: value)
    initialize_transaction_audit_anchor(tmp_path)
    initialize_signed_transaction_audit_anchor(tmp_path)
    return tmp_path


def _write(root, tx_digit):
    return upsert_transaction(root, {
        "transaction_hash": "0x" + tx_digit * 64,
        "checkpoint_id": "ACP-1234567890ABCDEF" + tx_digit,
        "chain_id": 84532,
        "status": "PENDING",
    })


def test_rotation_preserves_verification_of_pre_rotation_signed_head(root):
    _write(root, "1")
    old_head = json.loads(_audit_anchor_path(root).read_text(encoding="utf-8"))
    result = audit_trust_anchor.rotate_blockchain_audit_head_key(root)

    assert result["rotated"] is True
    assert result["historical_signatures_preserved"] is True
    assert audit_trust_anchor.verify_blockchain_audit_head(root, old_head) is True
    assert verify_transaction_audit(root)["valid"] is True


def test_new_writes_use_rotated_key_and_old_head_remains_verifiable(root):
    _write(root, "2")
    old_head = json.loads(_audit_anchor_path(root).read_text(encoding="utf-8"))
    old_key_id = old_head["public_key_sha256"]
    audit_trust_anchor.rotate_blockchain_audit_head_key(root)
    _write(root, "3")
    new_head = json.loads(_audit_anchor_path(root).read_text(encoding="utf-8"))

    assert new_head["public_key_sha256"] != old_key_id
    assert audit_trust_anchor.verify_blockchain_audit_head(root, old_head) is True
    assert audit_trust_anchor.verify_blockchain_audit_head(root, new_head) is True
    assert verify_transaction_audit(root)["valid"] is True


def test_tampered_rotation_authorisation_fails_closed(root):
    _write(root, "4")
    audit_trust_anchor.rotate_blockchain_audit_head_key(root)
    keyring_path = root / "blockchain_audit_head_keyring.json"
    keyring = json.loads(keyring_path.read_text(encoding="utf-8"))
    keyring["rotations"][0]["signature"] = "00" * 64
    keyring_path.write_text(json.dumps(keyring), encoding="utf-8")

    result = verify_transaction_audit(root)
    assert result["valid"] is False
    assert result["reason"] == "BLOCKCHAIN_AUDIT_HEAD_SIGNATURE_INVALID"


def test_rotation_refused_when_audit_verification_fails(root):
    _write(root, "5")
    registry_path = root / "blockchain_transactions.json"
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    data["audit_history"][0]["action"] = "TAMPERED"
    registry_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="BLOCKCHAIN_AUDIT_VERIFICATION_FAILED"):
        audit_trust_anchor.rotate_blockchain_audit_head_key(root)


def test_multiple_rotations_preserve_entire_authorisation_chain(root):
    _write(root, "6")
    first_head = json.loads(_audit_anchor_path(root).read_text(encoding="utf-8"))
    audit_trust_anchor.rotate_blockchain_audit_head_key(root)
    _write(root, "7")
    second_head = json.loads(_audit_anchor_path(root).read_text(encoding="utf-8"))
    audit_trust_anchor.rotate_blockchain_audit_head_key(root)
    _write(root, "8")
    third_head = json.loads(_audit_anchor_path(root).read_text(encoding="utf-8"))

    assert audit_trust_anchor.verify_blockchain_audit_head(root, first_head)
    assert audit_trust_anchor.verify_blockchain_audit_head(root, second_head)
    assert audit_trust_anchor.verify_blockchain_audit_head(root, third_head)
    assert verify_transaction_audit(root)["valid"] is True
    keyring = json.loads((root / "blockchain_audit_head_keyring.json").read_text())
    assert len(keyring["rotations"]) == 2
