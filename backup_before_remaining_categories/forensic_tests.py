"""API for discovering and executing registered read-only system tests."""

from fastapi import APIRouter, HTTPException

from backend.app.windows_tests.system_inventory import (
    get_test_definition, list_tests, run_category, run_test,
)

router = APIRouter(prefix="/forensics", tags=["Forensic Test Registry"])

@router.get("/tests")
async def get_registered_tests():
    tests = list_tests()
    return {
        "registry": "NoExiF Windows Forensic Test Registry",
        "registry_version": "2.0.0",
        "count": len(tests),
        "categories": sorted({item["category"] for item in tests}),
        "tests": tests,
    }

@router.get("/tests/{test_id}")
async def get_registered_test(test_id: str):
    definition = get_test_definition(test_id)
    if definition is None:
        raise HTTPException(status_code=404, detail=f"Unknown forensic test: {test_id}")
    return {"test": definition, "executable": True}

@router.post("/tests/{test_id}/run")
async def execute_registered_test(test_id: str):
    if get_test_definition(test_id) is None:
        raise HTTPException(status_code=404, detail=f"Unknown forensic test: {test_id}")
    return run_test(test_id)

@router.post("/categories/{category}/run")
async def execute_registered_category(category: str):
    try:
        return run_category(category)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Unknown or empty test category: {category}")
