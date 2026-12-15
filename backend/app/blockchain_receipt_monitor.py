"""Background monitor for pending and recently mined EVM transactions.

The monitor only reads receipts and block height. It never submits transactions.
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any, Callable

from app.blockchain_transaction_registry import list_transactions, update_transaction

log = logging.getLogger(__name__)


def _is_transaction_not_found(error: Exception) -> bool:
    # Avoid depending on a particular web3.py exception import/version.
    return type(error).__name__ in {"TransactionNotFound", "TransactionNotFoundError"}


def _retry_rpc(
    operation: Callable[[], Any],
    *,
    attempts: int,
    base_delay: float,
    max_delay: float,
    sleep: Callable[[float], None] = time.sleep,
) -> Any:
    """Run a read-only RPC operation with bounded exponential backoff."""
    for attempt in range(attempts):
        try:
            return operation()
        except Exception as error:
            # A missing receipt is a normal pending state, not a transient RPC failure.
            if _is_transaction_not_found(error) or attempt + 1 >= attempts:
                raise
            delay = min(max_delay, base_delay * (2 ** attempt))
            log.warning("Transient blockchain RPC failure (%s); retrying in %.2fs", type(error).__name__, delay)
            sleep(delay)
    raise RuntimeError("RPC retry loop exited unexpectedly")


def _validated_receipt(receipt: Any, latest_block: int) -> tuple[int, int]:
    """Return validated (receipt_status, block_number), rejecting malformed data."""
    try:
        raw_status = receipt.status
        raw_block = receipt.blockNumber
        if isinstance(raw_status, bool) or isinstance(raw_block, bool):
            raise ValueError
        status = int(raw_status)
        block_number = int(raw_block)
        if status not in (0, 1) or block_number < 0 or block_number > latest_block:
            raise ValueError
    except (AttributeError, TypeError, ValueError, OverflowError) as error:
        raise ValueError("INVALID_RECEIPT") from error
    return status, block_number


def refresh_pending_transactions(
    anchor_root: Path | str,
    *,
    connector: Callable[[], tuple[Any, Any, Any, int]] | None = None,
    target_confirmations: int | None = None,
    rpc_retry_attempts: int | None = None,
    retry_base_delay: float | None = None,
    retry_max_delay: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Refresh local transaction records using read-only RPC calls.

    Transient RPC errors receive bounded retries. Invalid receipt data is never
    written to the transaction registry. `connector` and `sleep` are injectable
    to keep tests deterministic and independent of a live chain.
    """
    target = target_confirmations or int(os.environ.get("NOEXIF_BLOCKCHAIN_CONFIRMATIONS", "12"))
    target = max(1, target)
    attempts = rpc_retry_attempts or int(os.environ.get("NOEXIF_BLOCKCHAIN_RPC_RETRY_ATTEMPTS", "3"))
    attempts = max(1, min(attempts, 5))
    base_delay = retry_base_delay if retry_base_delay is not None else float(os.environ.get("NOEXIF_BLOCKCHAIN_RPC_RETRY_BASE_SECONDS", "0.5"))
    max_delay = retry_max_delay if retry_max_delay is not None else float(os.environ.get("NOEXIF_BLOCKCHAIN_RPC_RETRY_MAX_SECONDS", "4"))
    base_delay = max(0.0, base_delay)
    max_delay = max(base_delay, max_delay)

    snapshot = list_transactions(anchor_root)
    candidates = [
        r for r in snapshot["records"]
        if str(r.get("status", "")).upper() == "PENDING"
        or (
            str(r.get("status", "")).upper() in {"MINED", "FAILED"}
            and int(r.get("confirmations") or 0) < target
        )
    ]
    counts = {"checked": 0, "updated": 0, "pending": 0, "confirmed": 0, "errors": 0}
    if not candidates:
        return counts

    if connector is None:
        from app.blockchain_anchor import _connect
        connector = _connect
    try:
        _, web3, _, active_chain_id = _retry_rpc(
            connector, attempts=attempts, base_delay=base_delay,
            max_delay=max_delay, sleep=sleep,
        )
    except Exception as error:
        # Connector failures affect the whole cycle; preserve all transaction states.
        for item in candidates:
            update_transaction(anchor_root, str(item.get("transaction_hash", "")), {
                "last_monitor_error": type(error).__name__,
            })
        counts["checked"] = len(candidates)
        counts["errors"] = len(candidates)
        return counts

    for item in candidates:
        tx_hash = str(item.get("transaction_hash", ""))
        counts["checked"] += 1
        if int(item.get("chain_id", -1)) != int(active_chain_id):
            update_transaction(anchor_root, tx_hash, {"last_monitor_error": "CHAIN_ID_MISMATCH"})
            counts["errors"] += 1
            continue
        try:
            receipt = _retry_rpc(
                lambda: web3.eth.get_transaction_receipt(tx_hash),
                attempts=attempts, base_delay=base_delay,
                max_delay=max_delay, sleep=sleep,
            )
        except Exception as error:
            if _is_transaction_not_found(error):
                update_transaction(anchor_root, tx_hash, {
                    "status": "PENDING", "confirmation_status": "PENDING_RECEIPT",
                    "receipt_status": None, "block_number": None, "confirmations": 0,
                    "last_monitor_error": None,
                })
                counts["pending"] += 1
                counts["updated"] += 1
            else:
                update_transaction(anchor_root, tx_hash, {"last_monitor_error": type(error).__name__})
                counts["errors"] += 1
            continue

        try:
            latest_block = int(_retry_rpc(
                lambda: web3.eth.block_number, attempts=attempts,
                base_delay=base_delay, max_delay=max_delay, sleep=sleep,
            ))
            if latest_block < 0:
                raise ValueError("INVALID_BLOCK_HEIGHT")
            receipt_status, block_number = _validated_receipt(receipt, latest_block)
        except Exception as error:
            error_name = "INVALID_RECEIPT" if str(error) == "INVALID_RECEIPT" else type(error).__name__
            update_transaction(anchor_root, tx_hash, {"last_monitor_error": error_name})
            counts["errors"] += 1
            continue

        confirmations = max(0, latest_block - block_number + 1)
        successful = receipt_status == 1
        fully_confirmed = confirmations >= target
        if successful:
            status = "MINED"
            confirmation_status = "CONFIRMED" if fully_confirmed else "CONFIRMING"
        else:
            status = "FAILED"
            confirmation_status = "MINED_FAILED_CONFIRMED" if fully_confirmed else "MINED_FAILED"
        update_transaction(anchor_root, tx_hash, {
            "status": status, "confirmation_status": confirmation_status,
            "receipt_status": receipt_status, "block_number": block_number,
            "confirmations": confirmations, "required_confirmations": target,
            "last_monitor_error": None,
        })
        counts["updated"] += 1
        if fully_confirmed:
            counts["confirmed"] += 1
    return counts
