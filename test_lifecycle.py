import tempfile

from app.blockchain_transaction_registry import (
    upsert_transaction,
    update_transaction,
    list_transactions,
    initialize_transaction_audit_anchor,
    initialize_signed_transaction_audit_anchor,
)

with tempfile.TemporaryDirectory() as folder:
    # Create the Stage 6.5 baseline first, then initialise its Stage 6.6 signature.
    initialize_transaction_audit_anchor(folder)
    initialize_signed_transaction_audit_anchor(folder)

    # Test 1: Pending transaction
    upsert_transaction(folder, {
        "case_number": "TEST-0001",
        "checkpoint_id": "ACP-1234567890ABCDEF",
        "chain_id": 84532,
        "transaction_hash": "0xPENDING123",
        "status": "PENDING",
        "confirmation_status": "PENDING_RECEIPT",
        "confirmations": 0,
    })

    result = list_transactions(folder)
    assert result["records"][0]["status"] == "PENDING"
    print("PASS: PENDING transaction saved")

    # Test 2: Successful mined transaction
    update_transaction(folder, "0xPENDING123", {
        "status": "MINED",
        "confirmation_status": "MINED",
        "receipt_status": 1,
        "block_number": 123456,
        "confirmations": 5,
    })

    result = list_transactions(folder)
    mined = next(r for r in result["records"]
                 if r["transaction_hash"] == "0xPENDING123")

    assert mined["status"] == "MINED"
    assert mined["confirmations"] == 5
    print("PASS: MINED transaction and confirmations updated")

    # Test 3: Failed mined transaction
    upsert_transaction(folder, {
        "case_number": "TEST-0001",
        "checkpoint_id": "ACP-AAAAAAAAAAAAAAAA",
        "chain_id": 84532,
        "transaction_hash": "0xFAILED123",
        "status": "PENDING",
        "confirmations": 0,
    })

    update_transaction(folder, "0xFAILED123", {
        "status": "FAILED",
        "confirmation_status": "MINED_FAILED",
        "receipt_status": 0,
        "block_number": 123457,
        "confirmations": 4,
    })

    result = list_transactions(folder)
    failed = next(r for r in result["records"]
                  if r["transaction_hash"] == "0xFAILED123")

    assert failed["status"] == "FAILED"
    assert failed["receipt_status"] == 0
    print("PASS: FAILED transaction recorded")

    assert result["total"] == 2
    print("PASS: Both transactions retrieved")
    print("PASS: Temporary test only; real registry untouched")
