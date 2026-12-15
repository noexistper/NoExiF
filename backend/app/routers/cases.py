
import json
import re
import tempfile

from pathlib import Path

from fastapi import (
    APIRouter,
    HTTPException,
    UploadFile,
    File,
    Form,
    Request,
)

from pydantic import BaseModel, Field

from app.case_manager import (
    DEFAULT_CASES_DIR,
    create_case,
)
from app.test_manager import (
    create_test,
    save_test_results,
)
from app.report_manager import generate_final_report
from evidence.evidence_manager import (
    acquire_evidence,
    load_evidence_registry,
    verify_evidence_integrity,
)
from app.evidence_validation import (
    validate_case_evidence,
    seal_case_evidence_registry,
)
from app import audit_trust_anchor
from app.privileged_forensics_manager import collect_privileged_case_operation


router = APIRouter(
    prefix="/cases",
    tags=["Investigations"],
)

# Main case storage directory.
# Can be overridden during automated testing.
CASES_DIR = DEFAULT_CASES_DIR

MAX_EVIDENCE_UPLOAD_SIZE = 100 * 1024 * 1024  # 100 MB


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


class PrivilegedCollectionRequest(BaseModel):
    investigator: str = Field(default="Unassigned", min_length=1, max_length=200)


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
    "/{case_number}/privileged-collections/{operation}",
    status_code=201,
)
def api_create_privileged_collection(
    case_number: str,
    operation: str,
    request: PrivilegedCollectionRequest,
    http_request: Request,
):
    """Run an allowlisted privileged read-only operation and record it as a case test."""
    client_host = http_request.client.host if http_request.client else None
    if client_host not in {"127.0.0.1", "::1", "localhost", "testclient"}:
        raise HTTPException(status_code=403, detail="Privileged collections are restricted to local API clients.")
    case_dir = find_case_directory(case_number)
    try:
        return collect_privileged_case_operation(
            case_dir=case_dir,
            operation=operation,
            investigator=request.investigator,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error))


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


# --------------------------------------------------
# ACQUIRE EVIDENCE
# --------------------------------------------------

@router.post(
    "/{case_number}/evidence",
    status_code=201,
)
async def api_acquire_evidence(
    case_number: str,
    file: UploadFile = File(...),
    description: str = Form(default=""),
    investigator: str = Form(default="Unassigned"),
):
    """Upload evidence into an investigation case."""

    case_dir = find_case_directory(case_number)

    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Evidence filename is required.",
        )

    safe_filename = file.filename.replace("\\", "/").split("/")[-1]

    if not safe_filename or safe_filename in {".", ".."}:
        raise HTTPException(
            status_code=400,
            detail="Invalid evidence filename.",
        )

    try:
        with tempfile.TemporaryDirectory(
            prefix="noexif-upload-"
        ) as temp_dir:

            temporary_source = Path(temp_dir) / safe_filename
            total_size = 0

            with temporary_source.open("wb") as temporary_file:

                while True:
                    chunk = await file.read(1024 * 1024)

                    if not chunk:
                        break

                    total_size += len(chunk)

                    if total_size > MAX_EVIDENCE_UPLOAD_SIZE:
                        raise HTTPException(
                            status_code=413,
                            detail="Evidence upload exceeds the 100 MB limit.",
                        )

                    temporary_file.write(chunk)

            if total_size == 0:
                raise HTTPException(
                    status_code=400,
                    detail="Empty evidence files are not accepted.",
                )

            return acquire_evidence(
                case_dir=case_dir,
                source_path=temporary_source,
                evidence_description=description,
                investigator=investigator,
                acquisition_source="Original source not provided; received through NoExiF API upload.",
                acquisition_method="API_UPLOAD",
            )

    except HTTPException:
        raise

    except (ValueError, FileNotFoundError, OSError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    finally:
        await file.close()


# --------------------------------------------------
# LIST CASE EVIDENCE
# --------------------------------------------------

@router.get("/{case_number}/evidence")
def api_list_evidence(case_number: str):
    """List all registered evidence items in a case."""

    case_dir = find_case_directory(case_number)
    evidence_dir = case_dir / "Evidence"

    try:
        registry = load_evidence_registry(evidence_dir)

        return {
            "case_number": case_number,
            "total": len(registry),
            "evidence": registry,
        }

    except (ValueError, OSError) as error:
        raise HTTPException(
            status_code=500,
            detail=str(error),
        )


# --------------------------------------------------
# READ-ONLY CASE EVIDENCE INTEGRITY REPORT
# --------------------------------------------------

@router.get("/{case_number}/evidence/integrity-report")
def api_validate_case_evidence(case_number: str):
    """Validate evidence files, provenance metadata and the audit hash chain."""

    case_dir = find_case_directory(case_number)

    try:
        return validate_case_evidence(case_dir)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Could not complete evidence integrity validation.",
        )


# --------------------------------------------------
# SEAL EVIDENCE REGISTRY BASELINE
# --------------------------------------------------

@router.post("/{case_number}/evidence/registry/seal")
def api_seal_evidence_registry(
    case_number: str,
    investigator: str = "Unassigned",
):
    """Record an audited baseline for the current evidence registry."""
    case_dir = find_case_directory(case_number)
    try:
        return seal_case_evidence_registry(case_dir, investigator=investigator)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except OSError:
        raise HTTPException(status_code=500, detail="Could not seal the evidence registry.")


# --------------------------------------------------
# GET INDIVIDUAL EVIDENCE
# --------------------------------------------------

@router.get(
    "/{case_number}/evidence/{evidence_id}",
)
def api_get_evidence(
    case_number: str,
    evidence_id: str,
):
    """Retrieve metadata for an individual evidence item."""

    case_dir = find_case_directory(case_number)
    evidence_dir = case_dir / "Evidence"

    if not re.fullmatch(r"EVD-[A-F0-9]{12}", evidence_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid evidence ID.",
        )

    try:
        registry = load_evidence_registry(evidence_dir)

        for evidence in registry:
            if evidence.get("evidence_id") == evidence_id:
                return evidence

        raise HTTPException(
            status_code=404,
            detail="Evidence item not found.",
        )

    except (ValueError, OSError) as error:
        raise HTTPException(
            status_code=500,
            detail=str(error),
        )


# --------------------------------------------------
# VERIFY EVIDENCE INTEGRITY
# --------------------------------------------------

@router.post(
    "/{case_number}/evidence/{evidence_id}/verify"
)
def api_verify_evidence_integrity(
    case_number: str,
    evidence_id: str,
    investigator: str = "Unassigned",
):
    """Verify an evidence item's integrity using SHA-256."""

    case_dir = find_case_directory(case_number)

    if not re.fullmatch(r"EVD-[A-F0-9]{12}", evidence_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid evidence ID.",
        )

    try:
        return verify_evidence_integrity(
            case_dir=case_dir,
            evidence_id=evidence_id,
            investigator=investigator,
        )

    except ValueError as error:
        if str(error).startswith("Evidence not found:"):
            raise HTTPException(
                status_code=404,
                detail=str(error),
            )

        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Could not complete evidence integrity verification.",
        )


# --------------------------------------------------
# SIGNED AUDIT TRUST-ANCHOR CHECKPOINTS
# --------------------------------------------------

@router.post("/{case_number}/audit/checkpoint", status_code=201)
def api_create_audit_checkpoint(
    case_number: str,
    investigator: str = "Unassigned",
):
    """Create an Ed25519-signed checkpoint outside the case directory."""
    case_dir = find_case_directory(case_number)
    try:
        readiness = api_audit_checkpoint_readiness(case_number)
        if not readiness.get("can_create", True):
            raise HTTPException(status_code=409, detail=readiness.get("message", "A duplicate checkpoint is not required."))
        result = audit_trust_anchor.create_audit_checkpoint(
            case_dir, investigator=investigator
        )
        if result.get("case_number") != case_number:
            raise ValueError("Case metadata does not match the requested case number.")
        return result
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except OSError as error:
        raise HTTPException(status_code=500, detail=f"Could not create audit checkpoint: {error}")


@router.get("/{case_number}/audit/verify")
def api_verify_audit_checkpoint(
    case_number: str,
    checkpoint_id: str | None = None,
):
    """Verify the signed checkpoint and compare it with the current case state."""
    case_dir = find_case_directory(case_number)
    try:
        result = audit_trust_anchor.verify_audit_checkpoint(
            case_dir, checkpoint_id=checkpoint_id
        )
        if result.get("case_number") != case_number:
            raise ValueError("Case metadata does not match the requested case number.")
        return result
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except OSError as error:
        raise HTTPException(status_code=500, detail=f"Could not verify audit checkpoint: {error}")


@router.get("/{case_number}/audit/checkpoint-readiness")
def api_audit_checkpoint_readiness(case_number: str):
    """Check whether the latest valid signed checkpoint already covers current case state."""
    case_dir = find_case_directory(case_number)
    try:
        current_state = audit_trust_anchor._read_case_state(case_dir)
        listing = audit_trust_anchor.list_audit_checkpoints(case_number)
        checkpoints = listing.get("checkpoints", [])
        if not checkpoints:
            return {
                "case_number": case_number,
                "can_create": True,
                "reason": "NO_EXISTING_CHECKPOINT",
                "message": "No signed checkpoint exists for this case yet.",
                "latest_checkpoint_id": None,
            }

        latest = checkpoints[0]
        latest_id = latest.get("checkpoint_id")
        verification = audit_trust_anchor.verify_audit_checkpoint(
            case_dir, checkpoint_id=latest_id
        )
        if verification.get("status") != "VALID":
            return {
                "case_number": case_number,
                "can_create": True,
                "reason": "LATEST_CHECKPOINT_NOT_VALID",
                "message": "The latest checkpoint is not currently valid. Review it before creating another checkpoint.",
                "latest_checkpoint_id": latest_id,
                "latest_verification_status": verification.get("status"),
            }

        checkpoint_state = {
            "case_number": latest.get("case_number", case_number),
            "event_count": latest.get("event_count"),
            "last_event_hash": latest.get("last_event_hash"),
            "registry_sha256": latest.get("registry_sha256"),
        }
        unchanged = all(current_state.get(key) == value for key, value in checkpoint_state.items())
        return {
            "case_number": case_number,
            "can_create": not unchanged,
            "reason": "NO_NEW_CASE_CHANGES" if unchanged else "CASE_STATE_CHANGED",
            "message": (
                "The latest valid signed checkpoint already covers the current case state. Creating another would be a duplicate."
                if unchanged else
                "The case state has changed since the latest valid signed checkpoint. A new checkpoint can be created."
            ),
            "latest_checkpoint_id": latest_id,
            "latest_verification_status": verification.get("status"),
        }
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except OSError as error:
        raise HTTPException(status_code=500, detail=f"Could not check checkpoint readiness: {error}")


@router.get("/{case_number}/audit/checkpoints")
def api_list_audit_checkpoints(case_number: str):
    """List checkpoint metadata; listed checkpoints are not verified by this operation."""
    case_dir = find_case_directory(case_number)
    try:
        case_file = case_dir / "Case_Information" / "case.json"
        case_metadata = json.loads(case_file.read_text(encoding="utf-8"))
        if case_metadata.get("case_number") != case_number:
            raise ValueError("Case metadata does not match the requested case number.")
        return audit_trust_anchor.list_audit_checkpoints(case_number)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except OSError as error:
        raise HTTPException(status_code=500, detail=f"Could not list audit checkpoints: {error}")

