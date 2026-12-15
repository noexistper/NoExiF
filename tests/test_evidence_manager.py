
import json

from pathlib import Path

import pytest

from backend.app.case_manager import create_case
from backend.evidence.evidence_manager import (
    calculate_sha256,
    acquire_evidence,
)

from backend.evidence.evidence_manager import (
    acquire_evidence,
    calculate_sha256,
    load_evidence_registry,
    save_evidence_registry,
    verify_evidence_integrity,
)

def test_calculate_sha256(tmp_path):
    evidence_file = tmp_path / "sample.txt"
    evidence_file.write_text(
        "NoExiF forensic evidence",
        encoding="utf-8",
    )

    result = calculate_sha256(evidence_file)

    assert len(result) == 64
    assert result == calculate_sha256(evidence_file)


def test_acquire_evidence(tmp_path):
    cases_dir = tmp_path / "cases"
    source_file = tmp_path / "sample.txt"

    original_content = b"NoExiF evidence preservation test"
    source_file.write_bytes(original_content)

    case = create_case(
        case_name="Evidence Test Case",
        cases_dir=cases_dir,
    )

    case_dir = cases_dir / f"{case['case_number']}_evidence-test-case"

    result = acquire_evidence(
        case_dir=case_dir,
        source_path=source_file,
        evidence_description="Sample evidence file",
        investigator="Test Investigator",
    )

    stored_file = Path(result["stored_path"])

    assert result["evidence_id"].startswith("EVD-")
    assert result["integrity_verified"] is True
    assert result["status"] == "ACQUIRED"
    assert result["filename"] == "sample.txt"
    assert stored_file.is_file()

    # Verify evidence integrity and original preservation.
    assert calculate_sha256(source_file) == calculate_sha256(stored_file)
    assert source_file.read_bytes() == original_content

    # Verify local-file acquisition provenance.
    assert result["source_path"] == str(source_file.resolve())
    assert result["acquisition_source"] == str(source_file.resolve())
    assert result["acquisition_method"] == "LOCAL_FILE"


def test_acquire_missing_evidence_file(tmp_path):
    cases_dir = tmp_path / "cases"

    case = create_case(
        case_name="Missing Evidence Test",
        cases_dir=cases_dir,
    )

    case_dir = cases_dir / f"{case['case_number']}_missing-evidence-test"

    missing_file = tmp_path / "does-not-exist.txt"

    with pytest.raises(FileNotFoundError):
        acquire_evidence(
            case_dir=case_dir,
            source_path=missing_file,
        )


def test_calculate_sha256_missing_file(tmp_path):
    missing_file = tmp_path / "missing.txt"

    with pytest.raises(FileNotFoundError):
        calculate_sha256(missing_file)


def test_evidence_registry_persistence(tmp_path):
    cases_dir = tmp_path / "cases"
    source_file = tmp_path / "sample.txt"
    source_file.write_text(
        "Persistent evidence",
        encoding="utf-8",
    )

    case = create_case(
        case_name="Registry Test Case",
        cases_dir=cases_dir,
    )

    case_dir = cases_dir / f"{case['case_number']}_registry-test-case"

    result = acquire_evidence(
        case_dir=case_dir,
        source_path=source_file,
        investigator="Registry Tester",
    )

    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    registry = json.loads(
        registry_file.read_text(encoding="utf-8")
    )

    assert len(registry) == 1
    assert registry[0]["evidence_id"] == result["evidence_id"]
    assert registry[0]["sha256"] == result["sha256"]


def test_evidence_acquisition_audit_event(tmp_path):
    cases_dir = tmp_path / "cases"
    source_file = tmp_path / "audit_sample.txt"
    source_file.write_text(
        "Audit trail evidence",
        encoding="utf-8",
    )

    case = create_case(
        case_name="Evidence Audit Test",
        cases_dir=cases_dir,
    )

    case_dir = cases_dir / f"{case['case_number']}_evidence-audit-test"

    result = acquire_evidence(
        case_dir=case_dir,
        source_path=source_file,
        investigator="Audit Tester",
    )

    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"

    events = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    acquisition_events = [
        event for event in events
        if event["action"] == "EVIDENCE_ACQUIRED"
    ]

    assert len(acquisition_events) == 1
    assert acquisition_events[0]["actor"] == "Audit Tester"
    assert (
        acquisition_events[0]["details"]["evidence_id"]
        == result["evidence_id"]
    )


def test_verify_evidence_integrity_success(tmp_path):
    from backend.app.case_manager import create_case

    case = create_case("Integrity Test Case", cases_dir=tmp_path)

    source_file = tmp_path / "original.txt"
    source_file.write_text("Original forensic evidence", encoding="utf-8")

    evidence = acquire_evidence(
        case_dir=Path(case["case_path"]),
        source_path=source_file,
    )

    result = verify_evidence_integrity(
        case_dir=Path(case["case_path"]),
        evidence_id=evidence["evidence_id"],
    )

    assert result["status"] == "VERIFIED"
    assert result["original_sha256"] == evidence["sha256"]
    assert result["calculated_sha256"] == evidence["sha256"]


def test_verify_evidence_integrity_detects_modification(tmp_path):
    from backend.app.case_manager import create_case

    case = create_case("Modified Evidence Test", cases_dir=tmp_path)

    source_file = tmp_path / "original.txt"
    source_file.write_text("Original forensic evidence", encoding="utf-8")

    evidence = acquire_evidence(
        case_dir=Path(case["case_path"]),
        source_path=source_file,
    )

    stored_file = Path(evidence["stored_path"])
    stored_file.write_text("Modified forensic evidence", encoding="utf-8")

    result = verify_evidence_integrity(
        case_dir=Path(case["case_path"]),
        evidence_id=evidence["evidence_id"],
    )

    assert result["status"] == "MODIFIED"
    assert result["original_sha256"] != result["calculated_sha256"]


def test_verify_evidence_integrity_detects_missing_file(tmp_path):
    from backend.app.case_manager import create_case

    case = create_case("Missing Evidence Test", cases_dir=tmp_path)

    source_file = tmp_path / "original.txt"
    source_file.write_text("Original forensic evidence", encoding="utf-8")

    evidence = acquire_evidence(
        case_dir=Path(case["case_path"]),
        source_path=source_file,
    )

    Path(evidence["stored_path"]).unlink()

    result = verify_evidence_integrity(
        case_dir=Path(case["case_path"]),
        evidence_id=evidence["evidence_id"],
    )

    assert result["status"] == "MISSING"
    assert result["calculated_sha256"] is None
