
import json

from backend.app.case_manager import create_case
from backend.app.test_manager import create_test, save_test_results


def test_create_forensic_test(tmp_path):
    case = create_case(
        case_name="Laptop Investigation",
        cases_dir=tmp_path,
    )

    case_dir = tmp_path / (
        case["case_number"] + "_laptop-investigation"
    )

    test = create_test(
        case_dir=case_dir,
        test_name="Memory Analysis",
        forensic_area="Memory Forensics",
        investigator="Test Investigator",
    )

    test_dir = case_dir / "Tests" / "TEST-001_memory-analysis"

    assert test["test_id"] == "TEST-001"
    assert test_dir.exists()
    assert (test_dir / "test_details.json").exists()


def test_save_results_and_generate_report(tmp_path):
    case = create_case(
        case_name="Laptop Investigation",
        cases_dir=tmp_path,
    )

    case_dir = tmp_path / (
        case["case_number"] + "_laptop-investigation"
    )

    test = create_test(
        case_dir=case_dir,
        test_name="Disk Analysis",
        forensic_area="Disk Forensics",
        investigator="Test Investigator",
    )

    test_dir = case_dir / "Tests" / "TEST-001_disk-analysis"

    results = {
        "finding": "Suspicious file identified",
        "confidence": "Needs investigator review",
    }

    saved = save_test_results(
        case_dir=case_dir,
        test_dir=test_dir,
        results=results,
        investigator="Test Investigator",
    )

    assert saved["status"] == "completed"
    assert (test_dir / "analysis_results.json").exists()
    assert (test_dir / "Forensic_Test_Report.md").exists()

    saved_results = json.loads(
        (test_dir / "analysis_results.json").read_text(
            encoding="utf-8"
        )
    )

    assert saved_results["results"]["finding"] == (
        "Suspicious file identified"
    )

    details = json.loads(
        (test_dir / "test_details.json").read_text(
            encoding="utf-8"
        )
    )

    assert details["status"] == "completed"
