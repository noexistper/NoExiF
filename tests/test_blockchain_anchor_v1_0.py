import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app import blockchain_anchor
from backend.app.routers import blockchain as blockchain_router

CASE = "NOEXIF-2026-0002"
CHECKPOINT = "ACP-15024B36860F4E5E"


class FakeWeb3:
    @staticmethod
    def keccak(value=None, text=None):
        import hashlib
        raw = text.encode() if text is not None else bytes(value)
        return bytes.fromhex(hashlib.sha3_256(raw).hexdigest())


def test_checkpoint_path_rejects_traversal(tmp_path):
    with pytest.raises(ValueError):
        blockchain_anchor._checkpoint_path(CASE, "ACP-../../../../../../", tmp_path)


def test_anchor_ids_are_opaque_and_deterministic():
    checkpoint = {"payload": {"case_number": CASE, "checkpoint_id": CHECKPOINT}, "signature": "ab"}
    anchor_id, digest = blockchain_anchor._ids(CASE, CHECKPOINT, checkpoint, FakeWeb3)
    assert len(anchor_id) == 66 and anchor_id.startswith("0x")
    assert len(digest) == 66 and digest.startswith("0x")
    assert CASE not in anchor_id
    assert blockchain_anchor._ids(CASE, CHECKPOINT, checkpoint, FakeWeb3) == (anchor_id, digest)


def test_ids_reject_wrong_checkpoint_identity():
    checkpoint = {"payload": {"case_number": CASE, "checkpoint_id": "ACP-AAAAAAAAAAAAAAAA"}, "signature": "ab"}
    with pytest.raises(ValueError):
        blockchain_anchor._ids(CASE, CHECKPOINT, checkpoint, FakeWeb3)


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    monkeypatch.setattr(blockchain_router.audit_trust_anchor, "verify_audit_checkpoint", lambda case_dir, checkpoint_id=None: {"status": "VALID", "signature_valid": True, "checkpoint_event_count": 1, "current_event_count": 1})
    monkeypatch.setattr(
        blockchain_router, "anchor_checkpoint_on_chain",
        lambda case, checkpoint: {"status": "ANCHORED", "case_number": case, "checkpoint_id": checkpoint, "transaction_hash": "0xabc"},
    )
    monkeypatch.setattr(
        blockchain_router, "verify_checkpoint_on_chain",
        lambda case, checkpoint: {"status": "ANCHORED_VALID", "case_number": case, "checkpoint_id": checkpoint},
    )
    app = FastAPI()
    app.include_router(blockchain_router.router)
    return TestClient(app)


def test_api_anchor_and_verify(api_client):
    anchored = api_client.post(f"/cases/{CASE}/audit/blockchain-anchor", params={"checkpoint_id": CHECKPOINT})
    assert anchored.status_code == 201
    assert anchored.json()["status"] == "ANCHORED"
    verified = api_client.get(f"/cases/{CASE}/audit/blockchain-verify", params={"checkpoint_id": CHECKPOINT})
    assert verified.status_code == 200
    assert verified.json()["status"] == "ANCHORED_VALID"


def test_api_rejects_invalid_checkpoint_id(api_client):
    response = api_client.post(f"/cases/{CASE}/audit/blockchain-anchor", params={"checkpoint_id": "../../etc/passwd"})
    assert response.status_code == 400
