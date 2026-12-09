
import json
import re

from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.app.case_manager import (
    DEFAULT_CASES_DIR,
    create_case,
)
from backend.app.test_manager import (
    create_test,
    save_test_results,
)
from backend.app.report_manager import generate_final_report


router = APIRouter(
    prefix="/cases",
    tags=["Investigations"],
)

# Main case storage location.
# Can be overridden during automated testing.
CASES_DIR = DEFAULT_CASES_DIR


# --------------------------------------------------
# REQUEST MODELS
# --------------------------------------------------

class CreateCaseRequest(BaseModel):
    case_name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    investigator: str = Field(default="Unassigned", max_length=200)


class CreateTestRequest(BaseModel):
    test_name: str = Field(min_length=1, max_length=200)
    forensic_area: str = Field(min_length=1, max_length=100)
    investigator: str = Field(default="Unassigned", max_length=200)


class SaveResultsRequest(BaseModel):
    results: dict
    investigator: str = Field(default="Unassigned", max_length=200)


# --------------------------------------------------
# CASE LOOKUP HELPERS
# --------------------------------------------------

def find_case_directory(case_number: str) -> Path:
    """Find a case directory using its case number."""

    if not re.fullmatch(r"NOEXIF-\d{4}-\d{4}", case_number):
        raise HTTPException(
            status_code=400,
            detail="Invalid case number.",
        )

    if not CASES_DIR.exists():
        raise HTTPException(
            status_code=404,
            detail="No cases found.",
        )

    matches = [
        folder
        for folder in CASES_DIR.iterdir()
        if (
            folder.is_dir()
            and folder.name.startswith(case_number + "_")
        )
    ]

    if not matches:
        raise HTTPException(
            status_code=404,
            detail="Case not found.",
        )

    if len(matches) > 1:
        raise HTTPException(
            status_code=409,
            detail="Multiple folders match this case number.",
        )

    return matches[0]


def find_test_directory(
    case_dir: Path,
    test_id: str,
) -> Path:
    """Find a forensic test folder inside a case."""

    if not re.fullmatch(r"TEST-\d{3,}", test_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid test ID.",
        )

    tests_dir = case_dir / "Tests"

    if not tests_dir.is_dir():
        raise HTTPException(
            status_code=404,
            detail="Tests directory not found.",
        )

    matches = [
        folder
        for folder in tests_dir.iterdir()
        if (
            folder.is_dir()
            and folder.name.startswith(test_id + "_")
        )
    ]

    if not matches:
        raise HTTPException(
            status_code=404,
            detail="Forensic test not found.",
        )

    if len(matches) > 1:
        raise HTTPException(
            status_code=409,
            detail="Multiple folders match this test ID.",
        )

    return matches[0]


# --------------------------------------------------
# CREATE INVESTIGATION CASE
# --------------------------------------------------

@router.post("", status_code=201)
def api_create_case(request: CreateCaseRequest):
    try:
        return create_case(
            case_name=request.case_name,
            description=request.description,
            investigator=request.investigator,
            cases_dir=CASES_DIR,
        )

    except FileExistsError:
        raise HTTPException(
            status_code=409,
            detail="Case folder already exists.",
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )


# --------------------------------------------------
# LIST INVESTIGATION CASES
# --------------------------------------------------

@router.get("")
def api_list_cases():
    """List all registered investigation cases."""

    if not CASES_DIR.exists():
        return {
            "total": 0,
            "cases": [],
        }

    cases = []

    for folder in sorted(CASES_DIR.iterdir()):

        if not folder.is_dir():
            continue

        case_file = (
            folder
            / "Case_Information"
            / "case.json"
        )

        if not case_file.is_file():
            continue

        try:
            case_data = json.loads(
                case_file.read_text(encoding="utf-8")
            )

            cases.append(case_data)

        except (json.JSONDecodeError, OSError):
            continue

    return {
        "total": len(cases),
        "cases": cases,
    }


# --------------------------------------------------
# GET INDIVIDUAL CASE
# --------------------------------------------------

@router.get("/{case_number}")
def api_get_case(case_number: str):
    """Get details of an investigation."""

    case_dir = find_case_directory(case_number)

    case_file = (
        case_dir
        / "Case_Information"
        / "case.json"
    )

    try:
        return json.loads(
            case_file.read_text(encoding="utf-8")
        )

    except (json.JSONDecodeError, OSError):
        raise HTTPException(
            status_code=500,
            detail="Could not read case information.",
        )


# --------------------------------------------------
# CREATE FORENSIC TEST
# --------------------------------------------------

@router.post(
    "/{case_number}/tests",
    status_code=201,
)
def api_create_test(
    case_number: str,
    request: CreateTestRequest,
):
    case_dir = find_case_directory(case_number)

    try:
        return create_test(
            case_dir=case_dir,
            test_name=request.test_name,
            forensic_area=request.forensic_area,
            investigator=request.investigator,
        )

    except (ValueError, FileNotFoundError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )


# --------------------------------------------------
# SAVE FORENSIC TEST RESULTS
# --------------------------------------------------

@router.post(
    "/{case_number}/tests/{test_id}/results",
)
def api_save_test_results(
    case_number: str,
    test_id: str,
    request: SaveResultsRequest,
):
    case_dir = find_case_directory(case_number)

    test_dir = find_test_directory(
        case_dir,
        test_id,
    )

    try:
        return save_test_results(
            case_dir=case_dir,
            test_dir=test_dir,
            results=request.results,
            investigator=request.investigator,
        )

    except (ValueError, FileNotFoundError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )


# --------------------------------------------------
# GENERATE FINAL INVESTIGATION REPORT
# --------------------------------------------------

@router.post(
    "/{case_number}/final-report",
)
def api_generate_final_report(
    case_number: str,
    investigator: str = "Unassigned",
):
    case_dir = find_case_directory(case_number)

    try:
        return generate_final_report(
            case_dir=case_dir,
            investigator=investigator,
        )

    except (ValueError, FileNotFoundError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )
