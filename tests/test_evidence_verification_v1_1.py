import json
from pathlib import Path

import pytest

from backend.app.case_manager import create_case
from backend.app.evidence_validation import (
    validate_case_evidence,
    seal_case_evidence_registry,
)
from backend.evidence.evidence_manager import acquire_evidence, verify_evidence_integrity


def _case(tmp_path):
    return Path(create_case("Verification v1.1", cases_dir=tmp_path)["case_path"])


def test_new_acquisition_commits_registry_record_and_snapshot(tmp_path):
    case_dir = _case(tmp_path)
    source = tmp_path / "item.bin"
    source.write_bytes(b"evidence bytes")
    record = acquire_evidence(case_dir, source, investigator="Examiner")
    result = validate_case_evidence(case_dir)
    assert result["validation_version"] == "1.1.0"
    assert result["registry_integrity"]["status"] == "VALID"
    assert not any(x["code"].startswith("REGISTRY_") for x in result["findings"])


def test_registry_metadata_tampering_is_detected(tmp_path):
    case_dir = _case(tmp_path)
    source = tmp_path / "item.bin"
    source.write_bytes(b"evidence bytes")
    acquire_evidence(case_dir, source)
    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    rows = json.loads(registry_file.read_text(encoding="utf-8"))
    rows[0]["description"] = "silently changed"
    registry_file.write_text(json.dumps(rows, indent=4), encoding="utf-8")
    result = validate_case_evidence(case_dir)
    assert result["status"] == "FAIL"
    assert any(x["code"] == "REGISTRY_RECORD_HASH_MISMATCH" for x in result["findings"])
    assert any(x["code"] == "REGISTRY_SNAPSHOT_HASH_MISMATCH" for x in result["findings"])


def test_explicit_seal_baselines_legacy_registry(tmp_path):
    case_dir = _case(tmp_path)
    source = tmp_path / "item.bin"
    source.write_bytes(b"evidence bytes")
    # Simulate a legacy acquisition audit event without v1.1 commitments.
    from backend.evidence.evidence_manager import acquire_evidence as acquire
    record = acquire(case_dir, source)
    # Remove commitment fields from the acquisition event to model a v1.0 audit record.
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    events = [json.loads(line) for line in audit_file.read_text().splitlines()]
    for event in events:
        if event.get("action") == "EVIDENCE_ACQUIRED":
            event["details"].pop("evidence_record_sha256", None)
            event["details"].pop("registry_sha256", None)
            body = {k:v for k,v in event.items() if k != "event_hash"}
            import hashlib
            event["event_hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    previous = None
    for event in events:
        event["previous_event_hash"] = previous
        body = {k:v for k,v in event.items() if k != "event_hash"}
        import hashlib
        event["event_hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        previous = event["event_hash"]
    audit_file.write_text("".join(json.dumps(x) + "\n" for x in events), encoding="utf-8")
    before = validate_case_evidence(case_dir)
    assert before["registry_integrity"]["status"] == "UNSEALED"
    sealed = seal_case_evidence_registry(case_dir, "Senior Examiner")
    assert sealed["status"] == "SEALED" and sealed["record_count"] == 1
    after = validate_case_evidence(case_dir)
    assert after["registry_integrity"]["status"] == "VALID"
    assert after["status"] == "PASS"


def test_independent_verification_records_id_size_and_method(tmp_path):
    case_dir = _case(tmp_path)
    source = tmp_path / "item.bin"
    source.write_bytes(b"evidence bytes")
    record = acquire_evidence(case_dir, source, investigator="Examiner")
    result = verify_evidence_integrity(case_dir, record["evidence_id"], "Reviewer")
    assert result["status"] == "VERIFIED"
    assert result["verification_id"].startswith("VER-")
    assert result["verification_method"] == "INDEPENDENT_SHA256_REHASH"
    assert result["actual_size_bytes"] == len(b"evidence bytes")
    events = [json.loads(line) for line in (case_dir / "Audit_Trail" / "audit.jsonl").read_text().splitlines()]
    assert any(e["action"] == "EVIDENCE_INTEGRITY_VERIFIED" and e["details"]["verification_id"] == result["verification_id"] for e in events)


def test_independent_verification_rejects_path_escape(tmp_path):
    case_dir = _case(tmp_path)
    source = tmp_path / "item.bin"
    source.write_bytes(b"evidence bytes")
    record = acquire_evidence(case_dir, source)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"evidence bytes")
    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    rows = json.loads(registry_file.read_text())
    rows[0]["stored_path"] = str(outside)
    registry_file.write_text(json.dumps(rows), encoding="utf-8")
    result = verify_evidence_integrity(case_dir, record["evidence_id"])
    assert result["status"] == "UNSAFE_PATH"

