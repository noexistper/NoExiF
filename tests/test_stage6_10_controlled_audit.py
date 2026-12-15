import json

import pytest

from app import audit_trust_anchor
from app.blockchain_audit_verifier import verify_blockchain_audit_bundle
from app.blockchain_transaction_registry import (
    _registry_path,
    initialize_transaction_audit_anchor,
    upsert_transaction,
)


@pytest.fixture
def isolated_root(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_trust_anchor, "_dpapi_transform", lambda value, *, protect: value)
    return tmp_path


def test_controlled_audit_write_tamper_and_restore(isolated_root):
    initialize_transaction_audit_anchor(isolated_root)
    assert verify_blockchain_audit_bundle(isolated_root)["valid"] is True

    tx_hash = "0x" + "a" * 64
    upsert_transaction(isolated_root, {
        "transaction_hash": tx_hash,
        "checkpoint_id": "ACP-STAGE610-SYNTHETIC",
        "chain_id": 84532,
        "status": "PENDING",
        "test_marker": "STAGE6_10_SYNTHETIC_ONLY",
    })
    assert verify_blockchain_audit_bundle(isolated_root)["valid"] is True

    registry = _registry_path(isolated_root)
    original = registry.read_bytes()
    data = json.loads(original)
    data["audit_history"][0]["after_record"]["test_marker"] = "TAMPERED"
    registry.write_text(json.dumps(data), encoding="utf-8")
    rejected = verify_blockchain_audit_bundle(isolated_root)
    assert rejected["valid"] is False
    assert any(error["code"] == "EVENT_HASH_MISMATCH" for error in rejected["errors"])

    registry.write_bytes(original)
    assert verify_blockchain_audit_bundle(isolated_root)["valid"] is True
