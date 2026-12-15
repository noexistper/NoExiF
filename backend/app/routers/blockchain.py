"""API endpoints for public-chain anchoring of NoExiF audit checkpoints.

A checkpoint must pass local Ed25519 signature and current-state verification
before a blockchain transaction is submitted.
"""
import re

from fastapi import APIRouter, HTTPException, Query

from app import audit_trust_anchor
from app.blockchain_anchor import anchor_checkpoint_on_chain, verify_checkpoint_on_chain
from app.routers.cases import find_case_directory

router = APIRouter(prefix="/cases", tags=["Blockchain Audit Anchoring"])


@router.post("/{case_number}/audit/blockchain-anchor", status_code=201)
def api_anchor_checkpoint(
    case_number: str,
    checkpoint_id: str = Query(...),
):
    if not re.fullmatch(r"ACP-[A-F0-9]{16}", checkpoint_id):
        raise HTTPException(status_code=400, detail="Invalid checkpoint ID.")

    case_dir = find_case_directory(case_number)

    # Do not publish a digest until the checkpoint's signature is valid and
    # its signed state matches the current case state.
    try:
        local_verification = audit_trust_anchor.verify_audit_checkpoint(
            case_dir,
            checkpoint_id=checkpoint_id,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    verification_status = local_verification.get("status")
    if verification_status == "CHECKPOINT_MISSING":
        raise HTTPException(status_code=404, detail="Signed checkpoint was not found.")
    if verification_status != "VALID":
        raise HTTPException(
            status_code=409,
            detail={
                "message": "Checkpoint was not anchored because local signature/state verification did not pass.",
                "verification_status": verification_status or "UNKNOWN",
                "checkpoint_id": checkpoint_id,
            },
        )

    try:
        result = anchor_checkpoint_on_chain(case_number, checkpoint_id)
        result["local_signature_verification"] = {
            "status": "VALID",
            "signature_valid": local_verification.get("signature_valid"),
            "checkpoint_event_count": local_verification.get("checkpoint_event_count"),
            "current_event_count": local_verification.get("current_event_count"),
        }
        return result
    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error))
    except (ValueError, RuntimeError) as error:
        raise HTTPException(status_code=400, detail=str(error))
    except (OSError, ConnectionError) as error:
        raise HTTPException(status_code=503, detail=str(error))


@router.get("/{case_number}/audit/blockchain-verify")
def api_verify_checkpoint_on_chain(
    case_number: str,
    checkpoint_id: str = Query(...),
):
    if not re.fullmatch(r"ACP-[A-F0-9]{16}", checkpoint_id):
        raise HTTPException(status_code=400, detail="Invalid checkpoint ID.")
    find_case_directory(case_number)
    try:
        return verify_checkpoint_on_chain(case_number, checkpoint_id)
    except (ValueError, RuntimeError) as error:
        raise HTTPException(status_code=400, detail=str(error))
    except (OSError, ConnectionError) as error:
        raise HTTPException(status_code=503, detail=str(error))
