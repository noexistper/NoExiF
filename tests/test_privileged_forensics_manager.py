import hashlib
import json

import pytest

from app.case_manager import create_case
from app.privileged_forensics_manager import collect_privileged_case_operation


def _system_response():
    return {
        "protocol_version": 1,
        "request_id": "0123456789abcdef0123456789abcdef",
        "status": "OK",
        "operation": "system_summary",
        "result": {
            "hostname": "forensic-host",
            "platform": "Windows-11",
            "system": "Windows",
            "release": "11",
            "version": "test-build",
            "machine": "AMD64",
            "collected_at_unix": 1797244313,
        },
    }


def test_privileged_system_summary_is_saved_as_case_test(tmp_path):
    case = create_case("Privileged collection test", cases_dir=tmp_path)
    case_dir = tmp_path / PathName(case["case_path"]).name

    result = collect_privileged_case_operation(
        case_dir=case_dir,
        operation="system_summary",
        investigator="Test Investigator",
        requester=lambda operation: _system_response(),
    )

    assert result["case_collection_status"] == "recorded"
    assert result["operation"] == "system_summary"
    assert result["item_count"] == 1
    results_path = case_dir / "Tests" / "TEST-001_privileged-system-summary" / "analysis_results.json"
    saved = json.loads(results_path.read_text(encoding="utf-8"))
    collection = saved["results"]
    assert collection["request_id"] == _system_response()["request_id"]
    canonical = json.dumps(collection["result"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert collection["integrity"]["result_sha256"] == hashlib.sha256(canonical.encode()).hexdigest()
    audit_lines = (case_dir / "Audit_Trail" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    actions = [json.loads(line)["action"] for line in audit_lines]
    assert "PRIVILEGED_COLLECTION_RECORDED" in actions


def test_disallowed_operation_is_rejected_before_request(tmp_path):
    case = create_case("Reject privileged operation", cases_dir=tmp_path)
    with pytest.raises(ValueError, match="not allowlisted"):
        collect_privileged_case_operation(
            case_dir=case["case_path"],
            operation="execute_command",
            requester=lambda operation: pytest.fail("requester must not be called"),
        )


def test_invalid_service_response_is_not_saved(tmp_path):
    case = create_case("Invalid response", cases_dir=tmp_path)
    response = _system_response()
    response["result"]["hostname"] = None
    with pytest.raises(ValueError, match="hostname"):
        collect_privileged_case_operation(
            case_dir=case["case_path"],
            operation="system_summary",
            requester=lambda operation: response,
        )
    tests_dir = tmp_path / PathName(case["case_path"]).name / "Tests"
    assert list(tests_dir.iterdir()) == []


def test_process_inventory_schema_is_checked(tmp_path):
    case = create_case("Bad process inventory", cases_dir=tmp_path)
    response = {
        "protocol_version": 1,
        "request_id": "0123456789abcdef0123456789abcdef",
        "status": "OK",
        "operation": "process_inventory",
        "result": [{"pid": "not-an-int", "parent_pid": 0, "image_name": "bad.exe"}],
    }
    with pytest.raises(ValueError, match="pid"):
        collect_privileged_case_operation(
            case_dir=case["case_path"],
            operation="process_inventory",
            requester=lambda operation: response,
        )


def PathName(value):
    from pathlib import Path
    return Path(value)
