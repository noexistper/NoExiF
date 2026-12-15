import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.app import audit_trust_anchor as anchor


@pytest.fixture
def case_dir(tmp_path):
    case = tmp_path / "cases" / "NOEXIF-2026-0001_demo"
    (case / "Case_Information").mkdir(parents=True)
    (case / "Audit_Trail").mkdir()
    (case / "Evidence").mkdir()
    (case / "Case_Information" / "case.json").write_text(json.dumps({"case_number": "NOEXIF-2026-0001"}), encoding="utf-8")
    (case / "Evidence" / "evidence_registry.json").write_text("[]", encoding="utf-8")
    _append_event(case / "Audit_Trail" / "audit.jsonl", {"event_id": "1", "timestamp": "2026-12-10T00:00:00+00:00", "action": "CASE_CREATED", "actor": "test", "details": {}, "previous_event_hash": None})
    return case


def _append_event(path, body):
    import hashlib
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    event = dict(body, event_hash=hashlib.sha256(canonical.encode()).hexdigest())
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event) + "\n")


@pytest.fixture
def dpapi_mock(monkeypatch):
    key = b"test-dpapi-key"
    def transform(data, *, protect):
        if protect:
            return b"ENC:" + data
        assert data.startswith(b"ENC:")
        return data[4:]
    monkeypatch.setattr(anchor, "_dpapi_transform", transform)


def test_create_and_verify_checkpoint(case_dir, tmp_path, dpapi_mock):
    root = tmp_path / "anchor"
    created = anchor.create_audit_checkpoint(case_dir, "tester", anchor_root=root)
    verified = anchor.verify_audit_checkpoint(case_dir, created["checkpoint_id"], anchor_root=root)
    assert created["status"] == "SIGNED"
    assert verified["status"] == "VALID"
    assert verified["signature_valid"] is True
    assert not (case_dir / "TrustAnchor").exists()


def test_detect_full_audit_chain_rewrite(case_dir, tmp_path, dpapi_mock):
    root = tmp_path / "anchor"
    created = anchor.create_audit_checkpoint(case_dir, "tester", anchor_root=root)
    audit = case_dir / "Audit_Trail" / "audit.jsonl"
    audit.write_text("", encoding="utf-8")
    _append_event(audit, {"event_id": "rewritten", "timestamp": "2026-12-10T00:00:00+00:00", "action": "REWRITTEN", "actor": "attacker", "details": {}, "previous_event_hash": None})
    result = anchor.verify_audit_checkpoint(case_dir, created["checkpoint_id"], anchor_root=root)
    assert result["status"] == "STATE_MISMATCH"
    assert result["signature_valid"] is True
    assert "last_event_hash" in result["differences"]


def test_detect_checkpoint_payload_tampering(case_dir, tmp_path, dpapi_mock):
    root = tmp_path / "anchor"
    created = anchor.create_audit_checkpoint(case_dir, "tester", anchor_root=root)
    path = root / "checkpoints" / "NOEXIF-2026-0001" / f"{created['checkpoint_id']}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["payload"]["event_count"] = 999
    path.write_text(json.dumps(data), encoding="utf-8")
    result = anchor.verify_audit_checkpoint(case_dir, created["checkpoint_id"], anchor_root=root)
    assert result["status"] == "SIGNATURE_INVALID"


def test_missing_checkpoint_is_reported(case_dir, tmp_path, dpapi_mock):
    root = tmp_path / "anchor"
    result = anchor.verify_audit_checkpoint(case_dir, anchor_root=root)
    assert result["status"] == "ANCHOR_MISSING"


def test_broker_mode_preserves_checkpoint_format_and_verifies(case_dir, tmp_path, dpapi_mock, monkeypatch):
    import os
    from datetime import datetime, timezone
    from cryptography.hazmat.primitives import serialization

    root = tmp_path / "anchor"
    key = anchor._load_or_create_private_key(root)
    public_raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    def broker_signature(*, case_dir, investigator, checkpoint_id, created_at):
        payload = {
            "format": "NOEXIF_AUDIT_CHECKPOINT",
            "version": anchor.VERSION,
            "checkpoint_id": checkpoint_id,
            "created_at": created_at,
            "investigator": investigator,
            **anchor._read_case_state(Path(case_dir)),
        }
        signature = key.sign(anchor._canonical_bytes(payload))
        import hashlib
        return {
            "status": "SIGNED",
            "payload": payload,
            "signature": signature.hex(),
            "public_key": public_raw.hex(),
            "public_key_sha256": hashlib.sha256(public_raw).hexdigest(),
        }

    monkeypatch.setattr("app.checkpoint_signing_bridge.request_signature", broker_signature)
    monkeypatch.setenv("NOEXIF_CHECKPOINT_SIGNING_MODE", "broker")
    created = anchor.create_audit_checkpoint(case_dir, "broker tester", anchor_root=root)
    verified = anchor.verify_audit_checkpoint(case_dir, created["checkpoint_id"], anchor_root=root)
    assert created["status"] == "SIGNED"
    assert verified["status"] == "VALID"
    assert verified["signature_valid"] is True


def test_broker_mode_rejects_unpinned_public_key(case_dir, tmp_path, dpapi_mock, monkeypatch):
    import hashlib
    from cryptography.hazmat.primitives import serialization

    root = tmp_path / "anchor"
    anchor._load_or_create_private_key(root)
    other = Ed25519PrivateKey.generate()
    other_public = other.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    def wrong_key(*, case_dir, investigator, checkpoint_id, created_at):
        payload = {
            "format": "NOEXIF_AUDIT_CHECKPOINT",
            "version": anchor.VERSION,
            "checkpoint_id": checkpoint_id,
            "created_at": created_at,
            "investigator": investigator,
            **anchor._read_case_state(Path(case_dir)),
        }
        return {
            "status": "SIGNED", "payload": payload,
            "signature": other.sign(anchor._canonical_bytes(payload)).hex(),
            "public_key": other_public.hex(),
            "public_key_sha256": hashlib.sha256(other_public).hexdigest(),
        }

    monkeypatch.setattr("app.checkpoint_signing_bridge.request_signature", wrong_key)
    monkeypatch.setenv("NOEXIF_CHECKPOINT_SIGNING_MODE", "broker")
    with pytest.raises(ValueError, match="pinned checkpoint trust anchor"):
        anchor.create_audit_checkpoint(case_dir, "broker tester", anchor_root=root)
