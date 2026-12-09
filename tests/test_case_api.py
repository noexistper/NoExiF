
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
