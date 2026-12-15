import hashlib
import json

import pytest

from app import audit_trust_anchor
from app.blockchain_audit_verifier import verify_blockchain_audit_bundle
from app.blockchain_transaction_registry import (
    initialize_signed_transaction_audit_anchor,
    initialize_transaction_audit_anchor,
    upsert_transaction,
)


@pytest.fixture
def valid_root(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_trust_anchor, "_dpapi_transform", lambda value, *, protect: value)
    initialize_transaction_audit_anchor(tmp_path)
    initialize_signed_transaction_audit_anchor(tmp_path)
    upsert_transaction(tmp_path, {
        "transaction_hash": "0x" + "b" * 64,
        "checkpoint_id": "ACP-VERIFY-0001",
        "chain_id": 84532,
        "status": "PENDING",
    })
    audit_trust_anchor.rotate_blockchain_audit_head_key(tmp_path)
    return tmp_path


def _snapshot(root):
    names = [
        "blockchain_transactions.json",
        "blockchain_transactions.audit_head.json",
        audit_trust_anchor._BLOCKCHAIN_HEAD_PUBLIC,
        audit_trust_anchor._BLOCKCHAIN_HEAD_KEYRING,
    ]
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}


def test_independent_verifier_accepts_valid_bundle_and_is_read_only(valid_root):
    before = _snapshot(valid_root)
    result = verify_blockchain_audit_bundle(valid_root)
    after = _snapshot(valid_root)
    assert result["valid"] is True
    assert result["checks"]["rotation_chain_valid"] is True
    assert result["checks"]["active_key_is_authorised"] is True
    assert result["rotation_count"] == 1
    assert result["verification_mode"] == "READ_ONLY_PUBLIC_KEY_ONLY"
    assert before == after


def test_verifier_rejects_tampered_rotation_history(valid_root):
    path = valid_root / audit_trust_anchor._BLOCKCHAIN_HEAD_KEYRING
    data = json.loads(path.read_text())
    data["rotations"][0]["rotated_at"] = "tampered"
    path.write_text(json.dumps(data))
    result = verify_blockchain_audit_bundle(valid_root)
    assert result["valid"] is False
    assert any("ROTATION_SIGNATURE" in item.get("message", "") or item.get("code") == "VERIFICATION_ERROR" for item in result["errors"])


def test_verifier_reports_missing_signed_head_and_public_key(tmp_path):
    result = verify_blockchain_audit_bundle(tmp_path)
    assert result["valid"] is False
    assert result["errors"][0]["code"] == "REQUIRED_TRUST_FILE_MISSING"
    assert set(result["errors"][0]["files"]) == {"signed_head", "active_public_key"}


def test_verifier_accepts_sequence_zero_without_registry_or_keyring(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_trust_anchor, "_dpapi_transform", lambda value, *, protect: value)
    initialize_transaction_audit_anchor(tmp_path)
    initialize_signed_transaction_audit_anchor(tmp_path)
    result = verify_blockchain_audit_bundle(tmp_path)
    assert result["valid"] is True
    assert result["checks"]["rotation_chain_valid"] is True
    assert result["checks"]["registry_and_anchor_valid"] is True
    assert result["checks"]["registry_storage_valid"] is True
    assert result["rotation_count"] == 0
    assert {item["code"] for item in result["warnings"]} == {
        "NO_KEY_ROTATIONS_RECORDED", "EMPTY_REGISTRY_IMPLICIT"
    }


def test_verifier_rejects_missing_registry_when_signed_head_has_history(valid_root):
    (valid_root / "blockchain_transactions.json").unlink()
    result = verify_blockchain_audit_bundle(valid_root)
    assert result["valid"] is False
    assert any(item["code"] == "AUDIT_HISTORY_TRUNCATED" for item in result["errors"])


def test_verifier_rejects_tampered_signed_head(valid_root):
    path = valid_root / "blockchain_transactions.audit_head.json"
    data = json.loads(path.read_text())
    data["sequence"] += 1
    path.write_text(json.dumps(data))
    result = verify_blockchain_audit_bundle(valid_root)
    assert result["valid"] is False
    assert any(item["code"] in {"SIGNED_HEAD_SIGNATURE_INVALID", "BLOCKCHAIN_AUDIT_HEAD_SIGNATURE_INVALID"} for item in result["errors"])
