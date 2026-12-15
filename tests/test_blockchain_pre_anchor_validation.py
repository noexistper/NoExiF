from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.routers import blockchain as blockchain_router

CASE = "NOEXIF-2026-0002"
CHECKPOINT = "ACP-15024B36860F4E5E"


def make_client(monkeypatch, verification_result):
    monkeypatch.setattr(blockchain_router, "find_case_directory", lambda _: "/case-dir")
    monkeypatch.setattr(
        blockchain_router.audit_trust_anchor,
        "verify_audit_checkpoint",
        lambda case_dir, checkpoint_id=None: verification_result,
    )
    calls = {"anchor": 0}

    def fake_anchor(case_number, checkpoint_id):
        calls["anchor"] += 1
        return {
            "status": "ANCHORED",
            "case_number": case_number,
            "checkpoint_id": checkpoint_id,
            "transaction_hash": "0xexample",
        }

    monkeypatch.setattr(blockchain_router, "anchor_checkpoint_on_chain", fake_anchor)
    app = FastAPI()
    app.include_router(blockchain_router.router)
    return TestClient(app), calls


def test_anchor_rejected_when_signature_or_state_is_invalid(monkeypatch):
    client, calls = make_client(
        monkeypatch,
        {"status": "STATE_MISMATCH", "signature_valid": True},
    )

    response = client.post(
        f"/cases/{CASE}/audit/blockchain-anchor",
        params={"checkpoint_id": CHECKPOINT},
    )

    assert response.status_code == 409
    assert response.json()["detail"]["verification_status"] == "STATE_MISMATCH"
    assert calls["anchor"] == 0


def test_anchor_rejected_when_checkpoint_signature_is_invalid(monkeypatch):
    client, calls = make_client(
        monkeypatch,
        {"status": "SIGNATURE_INVALID", "signature_valid": False},
    )

    response = client.post(
        f"/cases/{CASE}/audit/blockchain-anchor",
        params={"checkpoint_id": CHECKPOINT},
    )

    assert response.status_code == 409
    assert response.json()["detail"]["verification_status"] == "SIGNATURE_INVALID"
    assert calls["anchor"] == 0


def test_anchor_proceeds_only_after_valid_local_verification(monkeypatch):
    client, calls = make_client(
        monkeypatch,
        {
            "status": "VALID",
            "signature_valid": True,
            "checkpoint_event_count": 1,
            "current_event_count": 1,
        },
    )

    response = client.post(
        f"/cases/{CASE}/audit/blockchain-anchor",
        params={"checkpoint_id": CHECKPOINT},
    )

    assert response.status_code == 201
    assert response.json()["local_signature_verification"]["status"] == "VALID"
    assert calls["anchor"] == 1


def test_missing_checkpoint_returns_404_without_transaction(monkeypatch):
    client, calls = make_client(
        monkeypatch,
        {"status": "CHECKPOINT_MISSING"},
    )

    response = client.post(
        f"/cases/{CASE}/audit/blockchain-anchor",
        params={"checkpoint_id": CHECKPOINT},
    )

    assert response.status_code == 404
    assert calls["anchor"] == 0
