import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routers import cases as cases_router

CASE_NUMBER = "NOEXIF-2026-0001"


@pytest.fixture
def api_environment(tmp_path, monkeypatch):
    case_dir = tmp_path / f"{CASE_NUMBER}_api-test"
    (case_dir / "Case_Information").mkdir(parents=True)
    (case_dir / "Audit_Trail").mkdir()
    (case_dir / "Evidence").mkdir()
    (case_dir / "Case_Information" / "case.json").write_text(
        json.dumps({"case_number": CASE_NUMBER}), encoding="utf-8"
    )
    (case_dir / "Audit_Trail" / "audit.jsonl").write_text("", encoding="utf-8")
    (case_dir / "Evidence" / "evidence_registry.json").write_text("[]", encoding="utf-8")

    anchor_root = tmp_path / "protected-anchor"
    monkeypatch.setattr(cases_router, "find_case_directory", lambda _: case_dir)
    monkeypatch.setattr(cases_router.audit_trust_anchor, "_default_anchor_root", lambda: anchor_root)
    # Test-only stand-in: DPAPI is Windows-only. Production continues to use real DPAPI.
    monkeypatch.setattr(cases_router.audit_trust_anchor, "_dpapi_transform", lambda data, *, protect: data)

    app = FastAPI()
    app.include_router(cases_router.router)
    return TestClient(app), case_dir, anchor_root


def test_api_creates_lists_and_verifies_signed_checkpoint(api_environment):
    client, _, _ = api_environment

    created = client.post(
        f"/cases/{CASE_NUMBER}/audit/checkpoint",
        params={"investigator": "Integration Test"},
    )
    assert created.status_code == 201
    body = created.json()
    assert body["status"] == "SIGNED"
    assert body["signature_algorithm"] == "Ed25519"

    listed = client.get(f"/cases/{CASE_NUMBER}/audit/checkpoints")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["checkpoints"][0]["verification_status"] == "NOT_VERIFIED"

    verified = client.get(f"/cases/{CASE_NUMBER}/audit/verify")
    assert verified.status_code == 200
    assert verified.json()["status"] == "VALID"
    assert verified.json()["signature_valid"] is True


def test_api_reports_state_mismatch_after_registry_changes(api_environment):
    client, case_dir, _ = api_environment
    created = client.post(f"/cases/{CASE_NUMBER}/audit/checkpoint")
    assert created.status_code == 201

    registry = case_dir / "Evidence" / "evidence_registry.json"
    registry.write_text('[{"evidence_id":"EVD-AAAAAAAAAAAA"}]', encoding="utf-8")

    verified = client.get(f"/cases/{CASE_NUMBER}/audit/verify")
    assert verified.status_code == 200
    assert verified.json()["status"] == "STATE_MISMATCH"
    assert "registry_sha256" in verified.json()["differences"]


def test_api_rejects_tampered_checkpoint_signature(api_environment):
    client, _, anchor_root = api_environment
    created = client.post(f"/cases/{CASE_NUMBER}/audit/checkpoint")
    assert created.status_code == 201

    checkpoint_id = created.json()["checkpoint_id"]
    checkpoint_path = anchor_root / "checkpoints" / CASE_NUMBER / f"{checkpoint_id}.json"
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    checkpoint["payload"]["investigator"] = "Tampered"
    checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")

    verified = client.get(
        f"/cases/{CASE_NUMBER}/audit/verify",
        params={"checkpoint_id": checkpoint_id},
    )
    assert verified.status_code == 200
    assert verified.json()["status"] == "SIGNATURE_INVALID"
