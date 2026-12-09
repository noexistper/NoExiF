
import json

from backend.app.case_manager import create_case


def test_create_case(tmp_path):
    result = create_case(
        case_name="Suspicious Laptop Investigation",
        description="Sample test case",
        investigator="Test Investigator",
        cases_dir=tmp_path,
    )

    case_dir = tmp_path / (
        result["case_number"] + "_suspicious-laptop-investigation"
    )

    assert result["status"] == "open"
    assert case_dir.exists()

    expected_folders = [
        "Case_Information",
        "Evidence",
        "Tests",
        "Audit_Trail",
        "Final_Report",
    ]

    for folder in expected_folders:
        assert (case_dir / folder).is_dir()

    case_file = case_dir / "Case_Information" / "case.json"
    case_data = json.loads(
        case_file.read_text(encoding="utf-8")
    )

    assert case_data["case_name"] == "Suspicious Laptop Investigation"
    assert case_data["investigator"] == "Test Investigator"

    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"

    events = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]

    assert len(events) == 1
    assert events[0]["action"] == "CASE_CREATED"
    assert events[0]["event_hash"]

import hashlib


def test_case_numbers_are_unique(tmp_path):
    first = create_case(
        case_name="First Investigation",
        cases_dir=tmp_path,
    )

    second = create_case(
        case_name="Second Investigation",
        cases_dir=tmp_path,
    )

    assert first["case_number"] != second["case_number"]

    first_number = int(first["case_number"].split("-")[-1])
    second_number = int(second["case_number"].split("-")[-1])

    assert second_number == first_number + 1


def test_audit_hash_chain(tmp_path):
    result = create_case(
        case_name="Audit Chain Investigation",
        cases_dir=tmp_path,
    )

    case_dir = tmp_path / (
        result["case_number"] + "_audit-chain-investigation"
    )

    from backend.app.case_manager import record_audit_event

    record_audit_event(
        case_dir=case_dir,
        action="TEST_STARTED",
        actor="Test Investigator",
        details={"test": "Memory Forensics"},
    )

    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"

    events = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]

    assert len(events) == 2

    assert events[0]["previous_event_hash"] is None
    assert events[1]["previous_event_hash"] == events[0]["event_hash"]

    # Verify the hash of each event.
    for event in events:
        event_without_hash = {
            key: value
            for key, value in event.items()
            if key != "event_hash"
        }

        canonical_event = json.dumps(
            event_without_hash,
            sort_keys=True,
            separators=(",", ":"),
        )

        expected_hash = hashlib.sha256(
            canonical_event.encode("utf-8")
        ).hexdigest()

        assert event["event_hash"] == expected_hash
