import json

from pathlib import Path
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.routers import cases as cases_router


client = TestClient(app)


def test_complete_case_api_workflow(tmp_path, monkeypatch):

    # Use temporary storage instead of real investigation folders.
    monkeypatch.setattr(cases_router, "CASES_DIR", tmp_path)

    # 1. Create case.
    response = client.post(
        "/cases",
        json={
            "case_name": "API Laptop Investigation",
            "description": "API integration test",
            "investigator": "Test Investigator",
        },
    )

    assert response.status_code == 201

    case = response.json()
    case_number = case["case_number"]

    # 2. Retrieve case.
    response = client.get(f"/cases/{case_number}")

    assert response.status_code == 200
    assert response.json()["case_name"] == "API Laptop Investigation"

    # 3. Create forensic test.
    response = client.post(
        f"/cases/{case_number}/tests",
        json={
            "test_name": "Memory Analysis",
            "forensic_area": "Memory Forensics",
            "investigator": "Test Investigator",
        },
    )

    assert response.status_code == 201

    test = response.json()
    test_id = test["test_id"]

    # 4. Save forensic results.
    response = client.post(
        f"/cases/{case_number}/tests/{test_id}/results",
        json={
            "results": {
                "finding": "Suspicious process identified",
                "review_required": True,
            },
            "investigator": "Test Investigator",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "completed"

    # 5. Generate final report.
    response = client.post(
        f"/cases/{case_number}/final-report",
        params={"investigator": "Test Investigator"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "generated"
    assert response.json()["included_tests"] == 1

    # 6. List cases.
    response = client.get("/cases")

    assert response.status_code == 200
    assert response.json()["total"] == 1

    # 7. Check invalid case number.
    response = client.get("/cases/INVALID-CASE")

    assert response.status_code == 400


def test_evidence_api_workflow(tmp_path, monkeypatch):

    # Use temporary case storage.
    monkeypatch.setattr(cases_router, "CASES_DIR", tmp_path)

    # 1. Create an investigation case.
    response = client.post(
        "/cases",
        json={
            "case_name": "Evidence API Investigation",
            "description": "Evidence upload integration test",
            "investigator": "Evidence Tester",
        },
    )

    assert response.status_code == 201

    case_number = response.json()["case_number"]

    # 2. Upload evidence.
    evidence_content = b"NoExiF API evidence test content"

    response = client.post(
        f"/cases/{case_number}/evidence",
        files={
            "file": (
                "sample_evidence.txt",
                evidence_content,
                "text/plain",
            )
        },
        data={
            "description": "API uploaded sample evidence",
            "investigator": "Evidence Tester",
        },
    )

    assert response.status_code == 201

    evidence = response.json()
    evidence_id = evidence["evidence_id"]

    assert evidence_id.startswith("EVD-")
    assert evidence["filename"] == "sample_evidence.txt"
    assert evidence["integrity_verified"] is True
    assert evidence["status"] == "ACQUIRED"

    assert evidence["source_path"] is None
    assert evidence["acquisition_method"] == "API_UPLOAD"
    assert "Original source not provided" in evidence["acquisition_source"]

    # 3. Verify the stored evidence.
    stored_file = Path(evidence["stored_path"])

    assert stored_file.is_file()
    assert stored_file.read_bytes() == evidence_content

    # 4. List registered evidence.
    response = client.get(
        f"/cases/{case_number}/evidence"
    )

    assert response.status_code == 200

    registry = response.json()

    assert registry["case_number"] == case_number
    assert registry["total"] == 1
    assert registry["evidence"][0]["evidence_id"] == evidence_id

    # 5. Retrieve individual evidence metadata.
    response = client.get(
        f"/cases/{case_number}/evidence/{evidence_id}"
    )

    assert response.status_code == 200
    assert response.json()["evidence_id"] == evidence_id
    assert response.json()["investigator"] == "Evidence Tester"

    # 6. Verify the acquisition audit event.
    case_dir = next(
        folder for folder in tmp_path.iterdir()
        if folder.name.startswith(case_number + "_")
    )

    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"

    events = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    assert any(
        event["action"] == "EVIDENCE_ACQUIRED"
        and event["details"]["evidence_id"] == evidence_id
        for event in events
    )


def test_evidence_api_rejects_empty_upload(tmp_path, monkeypatch):

    monkeypatch.setattr(cases_router, "CASES_DIR", tmp_path)

    # Create a case.
    response = client.post(
        "/cases",
        json={
            "case_name": "Empty Evidence Test",
            "investigator": "Test Investigator",
        },
    )

    assert response.status_code == 201

    case_number = response.json()["case_number"]

    # Attempt to upload an empty file.
    response = client.post(
        f"/cases/{case_number}/evidence",
        files={
            "file": (
                "empty.txt",
                b"",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Empty evidence files are not accepted."
