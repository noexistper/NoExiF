"""Contract and privacy tests for the read-only blockchain audit status API."""

from app.routers import trust_anchor


def _healthy_payload():
    return {
        "status": "HEALTHY",
        "checked_at": "2026-12-13T22:00:00+00:00",
        "verification_mode": "READ_ONLY_PUBLIC_KEY_ONLY",
        "audit_integrity_valid": True,
        "sensitive_blockchain_writes_allowed": True,
        "anchor_root": "C:/isolated/test-anchor",
        "sequence": 1,
        "head_hash": "a" * 64,
        "active_key_id": "b" * 64,
        "rotation_count": 0,
        "checks": {"signed_head_signature_valid": True},
        "errors": [],
        "warnings": [],
    }


def test_blockchain_audit_status_endpoint_returns_lifecycle_contract(monkeypatch):
    expected = _healthy_payload()
    monkeypatch.setattr(
        "app.blockchain_audit_lifecycle.get_blockchain_audit_lifecycle_status",
        lambda: expected,
    )

    result = trust_anchor.get_blockchain_audit_lifecycle_status_api()

    assert result == expected
    assert result["status"] == "HEALTHY"
    assert result["sensitive_blockchain_writes_allowed"] is True


def test_blockchain_audit_status_endpoint_exposes_no_private_key_material(monkeypatch):
    monkeypatch.setattr(
        "app.blockchain_audit_lifecycle.get_blockchain_audit_lifecycle_status",
        lambda: _healthy_payload(),
    )

    result = trust_anchor.get_blockchain_audit_lifecycle_status_api()
    forbidden = {"private_key", "private_key_bytes", "secret_key", "seed", "mnemonic"}

    def walk(value):
        if isinstance(value, dict):
            for key, child in value.items():
                assert key.lower() not in forbidden
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(result)


def test_blockchain_audit_status_endpoint_preserves_fail_closed_result(monkeypatch):
    blocked = {
        "status": "UNAVAILABLE",
        "audit_integrity_valid": False,
        "sensitive_blockchain_writes_allowed": False,
        "checks": {},
        "errors": [{"code": "AUDIT_STATUS_UNAVAILABLE"}],
        "warnings": [],
    }
    monkeypatch.setattr(
        "app.blockchain_audit_lifecycle.get_blockchain_audit_lifecycle_status",
        lambda: blocked,
    )

    result = trust_anchor.get_blockchain_audit_lifecycle_status_api()

    assert result["status"] == "UNAVAILABLE"
    assert result["sensitive_blockchain_writes_allowed"] is False
    assert result["errors"][0]["code"] == "AUDIT_STATUS_UNAVAILABLE"


def test_blockchain_audit_status_route_is_registered():
    from app.main import app

    # Inspect the public OpenAPI contract rather than app.routes internals.
    # Recent FastAPI versions may represent included routers lazily, so
    # app.routes is not a reliable way to enumerate every included endpoint.
    operation = app.openapi()["paths"].get("/trust-anchor/blockchain-audit/status")

    assert operation is not None
    assert "get" in operation
