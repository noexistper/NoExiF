"""API endpoints for public-chain anchoring of NoExiF audit checkpoints."""
import re

from fastapi import APIRouter, HTTPException, Query

from backend.app.blockchain_anchor import anchor_checkpoint_on_chain, verify_checkpoint_on_chain
from backend.app.routers.cases import find_case_directory

router = APIRouter(prefix="/cases", tags=["Blockchain Audit Anchoring"])


@router.post("/{case_number}/audit/blockchain-anchor", status_code=201)
def api_anchor_checkpoint(
    case_number: str,
    checkpoint_id: str = Query(...),
):
    if not re.fullmatch(r"ACP-[A-F0-9]{16}", checkpoint_id):
        raise HTTPException(status_code=400, detail="Invalid checkpoint ID.")
    find_case_directory(case_number)
    try:
        return anchor_checkpoint_on_chain(case_number, checkpoint_id)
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
