
import json
from datetime import datetime, timezone
from pathlib import Path

from backend.app.case_manager import record_audit_event, make_slug


def create_test(
    case_dir: str | Path,
    test_name: str,
    forensic_area: str,
    investigator: str = "Unassigned",
):
    """Create an individual forensic test folder."""

    case_dir = Path(case_dir)
    tests_dir = case_dir / "Tests"

    if not tests_dir.is_dir():
        raise FileNotFoundError("Case Tests directory does not exist.")

    if not test_name.strip():
        raise ValueError("Test name cannot be empty.")

    existing_tests = [
        folder for folder in tests_dir.iterdir()
        if folder.is_dir() and folder.name.startswith("TEST-")
    ]

    test_number = len(existing_tests) + 1
    test_id = f"TEST-{test_number:03d}"

    test_dir = tests_dir / f"{test_id}_{make_slug(test_name)}"
    test_dir.mkdir()

    test_information = {
        "test_id": test_id,
        "test_name": test_name,
        "forensic_area": forensic_area,
        "investigator": investigator,
        "status": "created",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    (test_dir / "test_details.json").write_text(
        json.dumps(test_information, indent=4),
        encoding="utf-8",
    )

    record_audit_event(
        case_dir=case_dir,
        action="FORENSIC_TEST_CREATED",
        actor=investigator,
        details={
            "test_id": test_id,
            "test_name": test_name,
            "forensic_area": forensic_area,
        },
    )

    return {
        "test_id": test_id,
        "test_name": test_name,
        "test_path": str(test_dir),
        "status": "created",
    }


def save_test_results(
    case_dir: str | Path,
    test_dir: str | Path,
    results: dict,
    investigator: str = "Unassigned",
):
    """Save forensic results and generate an individual report."""

    case_dir = Path(case_dir).resolve()
    test_dir = Path(test_dir).resolve()

    # Ensure the test folder belongs to this case.
    if test_dir.parent != (case_dir / "Tests").resolve():
        raise ValueError("Test directory does not belong to this case.")

    details_file = test_dir / "test_details.json"

    if not details_file.is_file():
        raise FileNotFoundError("Test details file does not exist.")

    details = json.loads(details_file.read_text(encoding="utf-8"))

    if details["status"] == "completed":
        raise ValueError("This test is already completed.")

    timestamp = datetime.now(timezone.utc).isoformat()

    results_data = {
        "test_id": details["test_id"],
        "test_name": details["test_name"],
        "forensic_area": details["forensic_area"],
        "completed_at": timestamp,
        "results": results,
    }

    results_file = test_dir / "analysis_results.json"
    results_file.write_text(
        json.dumps(results_data, indent=4),
        encoding="utf-8",
    )

    report_lines = [
        f"# {details['test_name']}",
        "",
        f"**Test ID:** {details['test_id']}",
        f"**Forensic area:** {details['forensic_area']}",
        f"**Investigator:** {investigator}",
        f"**Completed:** {timestamp}",
        "",
        "## Results",
        "",
        "```json",
        json.dumps(results, indent=4),
        "```",
        "",
        "## Important note",
        "",
        "This report contains the recorded test results. "
        "Interpretation and conclusions require investigator review.",
    ]

    report_file = test_dir / "Forensic_Test_Report.md"
    report_file.write_text(
        "\n".join(report_lines),
        encoding="utf-8",
    )

    details["status"] = "completed"
    details["completed_at"] = timestamp
    details["results_file"] = "analysis_results.json"
    details["report_file"] = "Forensic_Test_Report.md"

    details_file.write_text(
        json.dumps(details, indent=4),
        encoding="utf-8",
    )

    record_audit_event(
        case_dir=case_dir,
        action="FORENSIC_TEST_COMPLETED",
        actor=investigator,
        details={
            "test_id": details["test_id"],
            "results_file": results_file.name,
            "report_file": report_file.name,
        },
    )

    return {
        "test_id": details["test_id"],
        "status": "completed",
        "results_file": str(results_file),
        "report_file": str(report_file),
    }
