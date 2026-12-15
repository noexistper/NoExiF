import json

import pytest

from app.blockchain_transaction_registry import (
    _audit_anchor_path,
    _registry_path,
    initialize_signed_transaction_audit_anchor,
    initialize_transaction_audit_anchor,
    list_transactions,
    recover_transaction_audit_anchor,
    upsert_transaction,
    update_transaction,
    verify_transaction_audit,
)

TX = "0x" + "c" * 64
CHECKPOINT = "ACP-1234567890ABCDEF"


def seed(root, **overrides):
    # Each isolated test registry must establish both audit layers before writes.
    initialize_transaction_audit_anchor(root)
    initialize_signed_transaction_audit_anchor(root)
    record = {
        "transaction_hash": TX,
        "case_number": "TEST-CASE-INTEGRITY",
        "checkpoint_id": CHECKPOINT,
        "chain_id": 84532,
        "status": "PENDING",
        "confirmations": 0,
    }
    record.update(overrides)
    return upsert_transaction(root, record)


def test_duplicate_checkpoint_with_different_hash_is_rejected(tmp_path):
    seed(tmp_path)
    with pytest.raises(ValueError, match="DUPLICATE_CHECKPOINT"):
        upsert_transaction(tmp_path, {
            "transaction_hash": "0x" + "d" * 64,
            "case_number": "TEST-CASE-INTEGRITY",
            "checkpoint_id": CHECKPOINT,
            "chain_id": 84532,
            "status": "PENDING",
        })
    assert list_transactions(tmp_path)["total"] == 1


def test_duplicate_transaction_hash_for_different_checkpoint_is_rejected(tmp_path):
    seed(tmp_path)
    with pytest.raises(ValueError, match="DUPLICATE_TRANSACTION_HASH"):
        upsert_transaction(tmp_path, {
            "transaction_hash": TX,
            "case_number": "TEST-CASE-OTHER",
            "checkpoint_id": "ACP-AAAAAAAAAAAAAAAA",
            "chain_id": 84532,
            "status": "PENDING",
        })
    assert list_transactions(tmp_path)["total"] == 1


def test_invalid_failed_to_pending_transition_is_rejected(tmp_path):
    seed(tmp_path, status="FAILED")
    with pytest.raises(ValueError, match="FAILED -> PENDING"):
        update_transaction(tmp_path, TX, {"status": "PENDING", "confirmations": 0})
    assert list_transactions(tmp_path)["records"][0]["status"] == "FAILED"


def test_valid_pending_to_mined_transition_is_audited(tmp_path):
    seed(tmp_path)
    updated = update_transaction(tmp_path, TX, {"status": "MINED", "receipt_status": 1, "block_number": 100})
    assert updated["status"] == "MINED"
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is True
    assert result["entries_checked"] == 2
    assert result["anchored_sequence"] == 2


def test_audit_detects_modified_event(tmp_path):
    seed(tmp_path)
    path = _registry_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["audit_history"][0]["after_record"]["case_number"] = "TAMPERED"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "EVENT_HASH_MISMATCH"


def test_audit_detects_current_record_tampering(tmp_path):
    seed(tmp_path)
    path = _registry_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"][0]["case_number"] = "TAMPERED"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "CURRENT_RECORD_MISMATCH"


def test_sensitive_transaction_material_is_not_persisted_or_audited(tmp_path):
    seed(tmp_path, private_key="secret", raw_transaction="raw", signed_transaction="signed")
    text = _registry_path(tmp_path).read_text(encoding="utf-8")
    assert "secret" not in text
    assert '"private_key"' not in text
    assert '"raw_transaction"' not in text
    assert '"signed_transaction"' not in text


def test_audit_detects_deleted_tail_event(tmp_path):
    seed(tmp_path)
    update_transaction(tmp_path, TX, {"confirmations": 1})
    path = _registry_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["audit_history"].pop()
    path.write_text(json.dumps(data), encoding="utf-8")
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "AUDIT_HISTORY_TRUNCATED"


def test_audit_detects_deleted_middle_event(tmp_path):
    seed(tmp_path)
    update_transaction(tmp_path, TX, {"confirmations": 1})
    update_transaction(tmp_path, TX, {"confirmations": 2})
    path = _registry_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["audit_history"][1]
    path.write_text(json.dumps(data), encoding="utf-8")
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "CHAIN_LINK_MISMATCH"


def test_untracked_record_is_not_reported_as_valid(tmp_path):
    seed(tmp_path)
    path = _registry_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"].append({
        "transaction_hash": "0x" + "e" * 64,
        "checkpoint_id": "ACP-BBBBBBBBBBBBBBBB",
        "chain_id": 84532,
        "status": "PENDING",
    })
    path.write_text(json.dumps(data), encoding="utf-8")
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "UNTRACKED_RECORDS"


def test_stale_anchor_can_be_advanced_only_after_valid_chain_check(tmp_path):
    seed(tmp_path)
    path = _registry_path(tmp_path)
    anchor_path = _audit_anchor_path(tmp_path)
    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    update_transaction(tmp_path, TX, {"confirmations": 1})
    # Simulate a crash after registry write but before head-anchor update.
    anchor_path.write_text(json.dumps(anchor), encoding="utf-8")
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "AUDIT_HEAD_BEHIND_REGISTRY"
    recovered = recover_transaction_audit_anchor(tmp_path)
    assert recovered["recovered"] is True
    assert verify_transaction_audit(tmp_path)["valid"] is True


def test_tampered_signed_anchor_is_rejected(tmp_path):
    seed(tmp_path)
    anchor_path = _audit_anchor_path(tmp_path)
    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    anchor["sequence"] += 1
    anchor_path.write_text(json.dumps(anchor), encoding="utf-8")
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "BLOCKCHAIN_AUDIT_HEAD_SIGNATURE_INVALID"


def test_missing_anchor_requires_explicit_initialization(tmp_path):
    seed(tmp_path)
    _audit_anchor_path(tmp_path).unlink()
    result = verify_transaction_audit(tmp_path)
    assert result["valid"] is False
    assert result["reason"] == "AUDIT_HEAD_ANCHOR_MISSING"
    initialized = initialize_transaction_audit_anchor(tmp_path)
    assert initialized["initialized"] is True
    assert "cannot be ruled out" in initialized["warning"]
    assert verify_transaction_audit(tmp_path)["valid"] is True


def test_recovery_refuses_to_rewrite_modified_audit_event(tmp_path):
    seed(tmp_path)
    path = _registry_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["audit_history"][0]["after_record"]["case_number"] = "ALTERED"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="AUDIT_CHAIN_INVALID"):
        recover_transaction_audit_anchor(tmp_path)


def test_registry_write_refuses_invalid_existing_chain(tmp_path):
    seed(tmp_path)
    path = _registry_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["audit_history"][0]["action"] = "ALTERED"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="AUDIT_CHAIN_INVALID"):
        update_transaction(tmp_path, TX, {"confirmations": 1})
