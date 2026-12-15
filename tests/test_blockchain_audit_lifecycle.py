from pathlib import Path

from app import blockchain_audit_lifecycle as lifecycle


def test_lifecycle_reports_healthy_and_allows_guarded_writes(tmp_path, monkeypatch):
    report = {
        "valid": True,
        "verification_mode": "READ_ONLY_PUBLIC_KEY_ONLY",
        "anchor_root": str(tmp_path),
        "signed_head": {"sequence": 3, "head_hash": "a" * 64},
        "active_key_id": "key-1",
        "rotation_count": 1,
        "checks": {"signed_head_signature_valid": True, "registry_and_anchor_valid": True},
        "errors": [],
        "warnings": [],
    }
    monkeypatch.setattr(lifecycle, "verify_blockchain_audit_bundle", lambda root: report)

    result = lifecycle.get_blockchain_audit_lifecycle_status(tmp_path)

    assert result["status"] == "HEALTHY"
    assert result["audit_integrity_valid"] is True
    assert result["sensitive_blockchain_writes_allowed"] is True
    assert result["sequence"] == 3
    assert result["rotation_count"] == 1


def test_lifecycle_blocks_sensitive_writes_when_verification_fails(tmp_path, monkeypatch):
    report = {
        "valid": False,
        "verification_mode": "READ_ONLY_PUBLIC_KEY_ONLY",
        "anchor_root": str(tmp_path),
        "checks": {"signed_head_signature_valid": False},
        "errors": [{"code": "SIGNED_HEAD_SIGNATURE_INVALID"}],
        "warnings": [],
    }
    monkeypatch.setattr(lifecycle, "verify_blockchain_audit_bundle", lambda root: report)

    result = lifecycle.get_blockchain_audit_lifecycle_status(tmp_path)

    assert result["status"] == "BLOCKED"
    assert result["audit_integrity_valid"] is False
    assert result["sensitive_blockchain_writes_allowed"] is False
    assert result["errors"][0]["code"] == "SIGNED_HEAD_SIGNATURE_INVALID"


def test_lifecycle_fails_closed_when_verification_is_unavailable(monkeypatch):
    def fail(_root):
        raise OSError("unavailable")

    monkeypatch.setattr(lifecycle, "verify_blockchain_audit_bundle", fail)

    result = lifecycle.get_blockchain_audit_lifecycle_status(Path("unavailable-anchor"))

    assert result["status"] == "UNAVAILABLE"
    assert result["sensitive_blockchain_writes_allowed"] is False
    assert result["errors"][0]["code"] == "AUDIT_STATUS_UNAVAILABLE"
