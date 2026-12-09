
import json

from backend.app.case_manager import create_case
from backend.app.test_manager import create_test, save_test_results
from backend.app.report_manager import generate_final_report


def test_generate_final_investigation_report(tmp_path):
    case = create_case(
        case_name="Complete Laptop Investigation",
        description="Testing the final report system",
        investigator="Test Investigator",
        cases_dir=tmp_path,
    )

    case_dir = tmp_path / (
        case["case_number"] + "_complete-laptop-investigation"
    )

    # Create and complete the first test.
    first_test = create_test(
        case_dir=case_dir,
        test_name="Memory Analysis",
        forensic_area="Memory Forensics",
    )

    first_test_dir = case_dir / "Tests" / "TEST-001_memory-analysis"

    save_test_results(
        case_dir=case_dir,
        test_dir=first_test_dir,
        results={"finding": "Suspicious process identified"},
    )

    # Create and complete the second test.
    second_test = create_test(
        case_dir=case_dir,
        test_name="Disk Analysis",
        forensic_area="Disk Forensics",
    )

    second_test_dir = case_dir / "Tests" / "TEST-002_disk-analysis"

    save_test_results(
        case_dir=case_dir,
        test_dir=second_test_dir,
        results={"finding": "Unusual file discovered"},
    )

    # Generate the final report.
    result = generate_final_report(
        case_dir=case_dir,
        investigator="Test Investigator",
    )

    report_file = (
        case_dir
        / "Final_Report"
        / "Final_Investigation_Report_v001.md"
    )

    assert result["status"] == "generated"
    assert result["included_tests"] == 2
    assert report_file.exists()

    report_content = report_file.read_text(encoding="utf-8")

    assert "Memory Analysis" in report_content
    assert "Disk Analysis" in report_content
    assert "Suspicious process identified" in report_content
    assert "Unusual file discovered" in report_content

    # Confirm the report-generation event was audited.
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"

    events = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]

    assert any(
        event["action"] == "FINAL_REPORT_GENERATED"
        for event in events
    )
