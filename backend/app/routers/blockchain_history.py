"""Transaction history API and automatic read-only receipt monitoring."""
from __future__ import annotations

import asyncio
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Query

from app import audit_trust_anchor
from app.blockchain_anchor import _connect
from app.blockchain_transaction_registry import list_transactions, update_transaction
from app.blockchain_receipt_monitor import refresh_pending_transactions
from app.blockchain_audit_backup import (
    create_blockchain_audit_backup, verify_blockchain_audit_backup,
)

router = APIRouter(prefix="/blockchain", tags=["Blockchain Transaction History"])
log = logging.getLogger(__name__)
_monitor_task: asyncio.Task | None = None
_monitor_cycle_lock = asyncio.Lock()
_monitor_state = {
    "running": False,
    "last_run": None,
    "last_successful_run": None,
    "last_result": None,
    "last_error": None,
    "consecutive_failures": 0,
}


@router.get("/transactions")
def get_blockchain_transactions(case_number: str | None = Query(default=None)):
    try:
        root = audit_trust_anchor._default_anchor_root()
        return list_transactions(root, case_number=case_number)
    except (OSError, ValueError) as error:
        raise HTTPException(status_code=500, detail="Could not read blockchain transaction history.") from error


@router.post("/transactions/{transaction_hash}/refresh")
def refresh_transaction_status(transaction_hash: str):
    if not transaction_hash.startswith("0x") or len(transaction_hash) != 66:
        raise HTTPException(status_code=400, detail="Invalid transaction hash.")
    try:
        root = audit_trust_anchor._default_anchor_root()
        current = list_transactions(root)
        record = next((item for item in current["records"] if item.get("transaction_hash", "").lower() == transaction_hash.lower()), None)
        if record is None:
            raise HTTPException(status_code=404, detail="Transaction is not present in the local registry.")
        _, web3, _, chain_id = _connect()
        if int(record.get("chain_id", -1)) != int(chain_id):
            raise HTTPException(status_code=409, detail="Recorded transaction belongs to a different chain.")
        try:
            receipt = web3.eth.get_transaction_receipt(transaction_hash)
        except Exception as error:
            if type(error).__name__ not in {"TransactionNotFound", "TransactionNotFoundError"}:
                raise
            updated = update_transaction(root, transaction_hash, {
                "status": "PENDING", "confirmation_status": "PENDING_RECEIPT",
                "receipt_status": None, "block_number": None, "confirmations": 0,
            })
            return {"status": "PENDING", "record": updated}
        block_number = int(receipt.blockNumber)
        latest_block = int(web3.eth.block_number)
        confirmations = max(0, latest_block - block_number + 1)
        successful = int(receipt.status) == 1
        target = int(os.environ.get("NOEXIF_BLOCKCHAIN_CONFIRMATIONS", "12"))
        confirmed = confirmations >= max(1, target)
        status = "MINED" if successful else "FAILED"
        confirmation_status = ("CONFIRMED" if confirmed else "CONFIRMING") if successful else ("MINED_FAILED_CONFIRMED" if confirmed else "MINED_FAILED")
        updated = update_transaction(root, transaction_hash, {
            "status": status, "confirmation_status": confirmation_status,
            "receipt_status": int(receipt.status), "block_number": block_number,
            "confirmations": confirmations, "required_confirmations": max(1, target),
            "last_monitor_error": None,
        })
        return {"status": updated.get("status") if updated else "UNKNOWN", "record": updated}
    except HTTPException:
        raise
    except Exception as error:
        log.warning("Manual transaction receipt refresh failed: %s", type(error).__name__)
        raise HTTPException(status_code=503, detail="Could not refresh transaction status from the configured blockchain RPC.") from error


@router.post("/audit-backups")
def create_audit_backup():
    """Create a signed backup of the local blockchain audit trust bundle."""
    try:
        root = audit_trust_anchor._default_anchor_root()
        backup_id = "audit-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        backup_path = root / "backups" / (backup_id + ".zip")
        result = create_blockchain_audit_backup(root, backup_path)
        return {"backup_id": backup_id, "files_backed_up": result["files_backed_up"],
                "active_key_id": result["active_key_id"], "audit_valid": result["audit_valid"],
                "private_key_export": result["private_key_export"]}
    except (OSError, ValueError) as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.get("/audit-backups/{backup_id}/verify")
def verify_audit_backup(backup_id: str):
    """Verify a previously created backup without restoring or changing live data."""
    if not re.fullmatch(r"audit-[A-Za-z0-9T_-]{1,64}", backup_id):
        raise HTTPException(status_code=400, detail="Invalid audit backup identifier.")
    try:
        root = audit_trust_anchor._default_anchor_root()
        backup_path = root / "backups" / (backup_id + ".zip")
        if not backup_path.is_file():
            raise HTTPException(status_code=404, detail="Audit backup was not found.")
        return verify_blockchain_audit_backup(backup_path)
    except HTTPException:
        raise
    except (OSError, ValueError) as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


async def _run_monitor_cycle(root):
    """Serialize monitor cycles so duplicate triggers cannot overlap RPC work."""
    async with _monitor_cycle_lock:
        return await asyncio.to_thread(refresh_pending_transactions, root)


async def _monitor_loop():
    interval = max(10, int(os.environ.get("NOEXIF_BLOCKCHAIN_MONITOR_INTERVAL_SECONDS", "30")))
    try:
        while True:
            try:
                root = audit_trust_anchor._default_anchor_root()
                result = await _run_monitor_cycle(root)
                now = datetime.now(timezone.utc).isoformat()
                _monitor_state.update({
                    "last_run": now,
                    "last_successful_run": now,
                    "last_result": result,
                    "last_error": None,
                    "consecutive_failures": 0,
                })
            except asyncio.CancelledError:
                raise
            except Exception as error:
                _monitor_state.update({
                    "last_run": datetime.now(timezone.utc).isoformat(),
                    "last_error": type(error).__name__,
                    "consecutive_failures": _monitor_state["consecutive_failures"] + 1,
                })
                log.warning("Blockchain receipt monitor cycle failed: %s", type(error).__name__)
            await asyncio.sleep(interval)
    finally:
        _monitor_state["running"] = False


async def start_blockchain_receipt_monitor():
    """Start one monitor task; safe to call repeatedly during app startup."""
    global _monitor_task
    if os.environ.get("NOEXIF_BLOCKCHAIN_RECEIPT_MONITOR", "true").lower() not in {"1", "true", "yes", "on"}:
        _monitor_state["running"] = False
        return
    if _monitor_task is None or _monitor_task.done():
        _monitor_state["running"] = True
        _monitor_task = asyncio.create_task(_monitor_loop(), name="noexif-blockchain-receipt-monitor")


async def stop_blockchain_receipt_monitor():
    """Cancel and await the monitor task during graceful application shutdown."""
    global _monitor_task
    task = _monitor_task
    if task is None:
        _monitor_state["running"] = False
        return
    _monitor_task = None
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    finally:
        _monitor_state["running"] = False


@router.get("/monitor/status")
def get_blockchain_monitor_status():
    state = dict(_monitor_state)
    task_active = _monitor_task is not None and not _monitor_task.done()
    state["task_active"] = task_active

    if not task_active:
        health = "stopped"
    elif state["consecutive_failures"] >= max(
        1, int(os.environ.get("NOEXIF_BLOCKCHAIN_MONITOR_FAILURE_THRESHOLD", "3"))
    ):
        health = "degraded"
    elif state["last_successful_run"] is None:
        health = "starting"
    else:
        health = "healthy"

    state["health"] = health
    return state
