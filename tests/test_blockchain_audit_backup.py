import json
import zipfile

import pytest

from app import audit_trust_anchor
from app.blockchain_audit_backup import (
    create_blockchain_audit_backup,
    restore_blockchain_audit_backup,
    verify_blockchain_audit_backup,
)
from app.blockchain_transaction_registry import (
    initialize_signed_transaction_audit_anchor,
    initialize_transaction_audit_anchor,
    upsert_transaction,
    verify_transaction_audit,
)


@pytest.fixture
def source_root(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_trust_anchor, "_dpapi_transform", lambda value, *, protect: value)
    initialize_transaction_audit_anchor(tmp_path)
    initialize_signed_transaction_audit_anchor(tmp_path)
    upsert_transaction(tmp_path, {
        "transaction_hash": "0x" + "a" * 64,
        "checkpoint_id": "ACP-BACKUP-0001",
        "chain_id": 84532,
        "status": "PENDING",
    })
    audit_trust_anchor.rotate_blockchain_audit_head_key(tmp_path)
    return tmp_path


def test_backup_verifies_and_contains_only_protected_private_key(source_root, tmp_path):
    backup = tmp_path / "trust-backup.zip"
    created = create_blockchain_audit_backup(source_root, backup)
    verified = verify_blockchain_audit_backup(backup)
    assert created["created"] is True
    assert verified["valid"] is True
    with zipfile.ZipFile(backup) as archive:
        names = archive.namelist()
        assert "trust/" + audit_trust_anchor._BLOCKCHAIN_HEAD_PRIVATE in names
        assert "trust/blockchain_audit_head_private.ed25519" not in names


def test_corrupted_backup_checksum_is_rejected(source_root, tmp_path):
    backup = tmp_path / "trust-backup.zip"
    create_blockchain_audit_backup(source_root, backup)
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(backup) as src, zipfile.ZipFile(tampered, "w") as dst:
        for name in src.namelist():
            data = src.read(name)
            if name.endswith("blockchain_transactions.json"):
                data += b" "
            dst.writestr(name, data)
    with pytest.raises(ValueError, match="BACKUP_CHECKSUM_INVALID"):
        verify_blockchain_audit_backup(tampered)


def test_restore_recovers_identity_history_and_registry(source_root, tmp_path, monkeypatch):
    backup = tmp_path / "trust-backup.zip"
    create_blockchain_audit_backup(source_root, backup)
    restored = tmp_path / "restored"
    result = restore_blockchain_audit_backup(backup, restored)
    assert result["restored"] is True
    assert verify_transaction_audit(restored)["valid"] is True
    assert (restored / audit_trust_anchor._BLOCKCHAIN_HEAD_KEYRING).is_file()
    assert audit_trust_anchor.verify_blockchain_audit_head(
        restored,
        json.loads((restored / "blockchain_transactions.audit_head.json").read_text()),
    ) is True


def test_restore_refuses_to_overwrite_existing_trust_data(source_root, tmp_path):
    backup = tmp_path / "trust-backup.zip"
    create_blockchain_audit_backup(source_root, backup)
    destination = tmp_path / "existing"
    destination.mkdir()
    (destination / audit_trust_anchor._BLOCKCHAIN_HEAD_PUBLIC).write_bytes(b"existing")
    with pytest.raises(ValueError, match="RESTORE_DESTINATION_NOT_EMPTY"):
        restore_blockchain_audit_backup(backup, destination)
    assert (destination / audit_trust_anchor._BLOCKCHAIN_HEAD_PUBLIC).read_bytes() == b"existing"


def test_backup_refused_when_live_audit_is_tampered(source_root, tmp_path):
    registry = source_root / "blockchain_transactions.json"
    data = json.loads(registry.read_text())
    data["audit_history"][0]["action"] = "ALTERED"
    registry.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="AUDIT_VERIFICATION_FAILED"):
        create_blockchain_audit_backup(source_root, tmp_path / "refused.zip")
