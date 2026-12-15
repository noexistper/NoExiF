import hashlib
import json
from pathlib import Path

from backend.app.case_manager import create_case
from backend.app.evidence_validation import validate_case_evidence, seal_case_evidence_registry
from backend.evidence.evidence_manager import acquire_evidence


def make_case(tmp_path, *, seal=True):
    result = create_case("Disposable Tamper Test", cases_dir=tmp_path)
    case_dir = Path(result["case_path"])
    source = tmp_path / "sample-evidence.bin"
    source.write_bytes(b"original forensic evidence bytes")
    record = acquire_evidence(case_dir, source, investigator="Tamper Test")
    if seal:
        seal_case_evidence_registry(case_dir, investigator="Tamper Test")
    return case_dir, record


def read_events(audit_file):
    return [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def write_events(audit_file, events):
    audit_file.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")


def event_hash(event):
    body = {key: value for key, value in event.items() if key != "event_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_modified_evidence_file_is_detected(tmp_path):
    case_dir, record = make_case(tmp_path)
    Path(record["stored_path"]).write_bytes(b"tampered bytes")
    result = validate_case_evidence(case_dir)
    assert result["status"] == "FAIL"
    assert result["evidence"][0]["file_status"] == "MODIFIED"
    assert any(item["code"] == "SHA256_MISMATCH" for item in result["findings"])


def test_deleted_evidence_file_is_detected(tmp_path):
    case_dir, record = make_case(tmp_path)
    Path(record["stored_path"]).unlink()
    result = validate_case_evidence(case_dir)
    assert result["status"] == "FAIL"
    assert result["evidence"][0]["file_status"] == "MISSING"
    assert any(item["code"] == "EVIDENCE_FILE_MISSING" for item in result["findings"])


def test_evidence_metadata_tampering_is_detected(tmp_path):
    case_dir, record = make_case(tmp_path)
    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    rows = json.loads(registry_file.read_text(encoding="utf-8"))
    rows[0]["description"] = "changed without authorisation"
    registry_file.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    result = validate_case_evidence(case_dir)
    codes = {item["code"] for item in result["findings"]}
    assert result["status"] == "FAIL"
    assert "REGISTRY_RECORD_HASH_MISMATCH" in codes
    assert "REGISTRY_SNAPSHOT_HASH_MISMATCH" in codes


def test_evidence_path_escape_is_detected(tmp_path):
    case_dir, record = make_case(tmp_path)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"original forensic evidence bytes")
    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    rows = json.loads(registry_file.read_text(encoding="utf-8"))
    rows[0]["stored_path"] = str(outside)
    registry_file.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    result = validate_case_evidence(case_dir)
    codes = {item["code"] for item in result["findings"]}
    assert "STORED_PATH_OUTSIDE_EVIDENCE_DIRECTORY" in codes
    assert "REGISTRY_RECORD_HASH_MISMATCH" in codes


def test_audit_event_content_tampering_is_detected(tmp_path):
    case_dir, _ = make_case(tmp_path)
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    events = read_events(audit_file)
    events[0]["actor"] = "Unauthorised Editor"
    write_events(audit_file, events)
    result = validate_case_evidence(case_dir)
    assert result["audit_chain"]["status"] == "INVALID"
    assert any(item["code"] == "EVENT_HASH_MISMATCH" for item in result["audit_chain"]["issues"])


def test_broken_audit_link_is_detected_even_if_event_hash_is_recomputed(tmp_path):
    case_dir, _ = make_case(tmp_path)
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    events = read_events(audit_file)
    assert len(events) >= 2
    events[1]["previous_event_hash"] = "0" * 64
    events[1]["event_hash"] = event_hash(events[1])
    write_events(audit_file, events)
    result = validate_case_evidence(case_dir)
    assert result["audit_chain"]["status"] == "INVALID"
    assert any(item["code"] == "PREVIOUS_HASH_MISMATCH" for item in result["audit_chain"]["issues"])


def test_registry_snapshot_change_is_detected(tmp_path):
    case_dir, _ = make_case(tmp_path)
    registry_file = case_dir / "Evidence" / "evidence_registry.json"
    rows = json.loads(registry_file.read_text(encoding="utf-8"))
    rows.append({"evidence_id": "EVD-AAAAAAAAAAAA", "note": "injected record"})
    registry_file.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    result = validate_case_evidence(case_dir)
    assert any(item["code"] == "REGISTRY_SNAPSHOT_HASH_MISMATCH" for item in result["findings"])


def test_audit_chain_explicitly_discloses_full_rewrite_limitation(tmp_path):
    case_dir, _ = make_case(tmp_path)
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    events = read_events(audit_file)
    # Simulate a full local rewrite: update the first event and recompute every
    # event hash and subsequent link. A local unkeyed hash chain cannot prove
    # that this rewritten history differs from the former history.
    events[0]["actor"] = "Attacker Rewrote Entire Local Log"
    previous = None
    for event in events:
        event["previous_event_hash"] = previous
        event["event_hash"] = event_hash(event)
        previous = event["event_hash"]
    write_events(audit_file, events)
    result = validate_case_evidence(case_dir)
    assert result["audit_chain"]["status"] == "VALID"
    limitations = " ".join(result["audit_chain"].get("limitations", [])).lower()
    assert "does not prevent" in limitations
    assert "not externally signed" in limitations
