import json
from pathlib import Path

from backend.app.case_manager import create_case
from backend.app.evidence_validation import validate_case_evidence
from backend.evidence.evidence_manager import acquire_evidence


def _new_case(tmp_path, name="Integrity validation"):
    case = create_case(name, cases_dir=tmp_path)
    return Path(case["case_path"])


def test_clean_case_with_evidence_passes(tmp_path):
    case_dir = _new_case(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_bytes(b"original evidence bytes")
    record = acquire_evidence(case_dir, source, investigator="Examiner")

    result = validate_case_evidence(case_dir)

    assert result["status"] == "PASS"
    assert result["summary"]["verified_files"] == 1
    assert result["evidence"][0]["evidence_id"] == record["evidence_id"]
    assert result["audit_chain"]["status"] == "VALID"


def test_modified_evidence_is_critical_failure(tmp_path):
    case_dir = _new_case(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_bytes(b"original")
    record = acquire_evidence(case_dir, source)
    Path(record["stored_path"]).write_bytes(b"changed")

    result = validate_case_evidence(case_dir)

    assert result["status"] == "FAIL"
    assert any(item["code"] == "SHA256_MISMATCH" for item in result["findings"])


def test_missing_evidence_is_flagged(tmp_path):
    case_dir = _new_case(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_bytes(b"original")
    record = acquire_evidence(case_dir, source)
    Path(record["stored_path"]).unlink()

    result = validate_case_evidence(case_dir)

    assert result["status"] == "FAIL"
    assert any(item["code"] == "EVIDENCE_FILE_MISSING" for item in result["findings"])


def test_path_outside_evidence_directory_is_rejected(tmp_path):
    case_dir = _new_case(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_bytes(b"original")
    record = acquire_evidence(case_dir, source)
    external = tmp_path / "outside.txt"
    external.write_bytes(b"original")
    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    registry = json.loads(registry_file.read_text(encoding="utf-8"))
    registry[0]["stored_path"] = str(external)
    registry_file.write_text(json.dumps(registry, indent=2), encoding="utf-8")

    result = validate_case_evidence(case_dir)

    assert result["status"] == "FAIL"
    assert any(
        item["code"] == "STORED_PATH_OUTSIDE_EVIDENCE_DIRECTORY"
        for item in result["findings"]
    )


def test_tampered_audit_event_is_detected(tmp_path):
    case_dir = _new_case(tmp_path)
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    events = [json.loads(line) for line in audit_file.read_text().splitlines()]
    events[0]["actor"] = "Changed after the event was recorded"
    audit_file.write_text(
        "".join(json.dumps(event) + "\n" for event in events),
        encoding="utf-8",
    )

    result = validate_case_evidence(case_dir)

    assert result["status"] == "FAIL"
    assert result["audit_chain"]["status"] == "INVALID"
    assert any(
        issue["code"] == "EVENT_HASH_MISMATCH"
        for issue in result["audit_chain"]["issues"]
    )


def test_missing_acquisition_audit_event_is_reported(tmp_path):
    case_dir = _new_case(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_bytes(b"original")
    record = acquire_evidence(case_dir, source)

    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    events = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]
    events = [event for event in events if event["action"] != "EVIDENCE_ACQUIRED"]
    audit_file.write_text(
        "".join(json.dumps(event) + "\n" for event in events),
        encoding="utf-8",
    )

    result = validate_case_evidence(case_dir)

    assert any(
        item["code"] == "ACQUISITION_AUDIT_EVENT_MISSING"
        and item["evidence_id"] == record["evidence_id"]
        for item in result["findings"]
    )


def test_validation_does_not_change_case_files(tmp_path):
    case_dir = _new_case(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_bytes(b"original")
    acquire_evidence(case_dir, source)

    before = {
        str(path.relative_to(case_dir)): path.read_bytes()
        for path in case_dir.rglob("*")
        if path.is_file()
    }
    validate_case_evidence(case_dir)
    after = {
        str(path.relative_to(case_dir)): path.read_bytes()
        for path in case_dir.rglob("*")
        if path.is_file()
    }

    assert before == after
