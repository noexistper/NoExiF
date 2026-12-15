import tempfile

from app.blockchain_transaction_registry import (
    upsert_transaction,
    add_verification,
    list_transactions,
    initialize_transaction_audit_anchor,
    initialize_signed_transaction_audit_anchor,
)

with tempfile.TemporaryDirectory() as folder:
    # Create the Stage 6.5 baseline first, then initialise its Stage 6.6 signature.
    initialize_transaction_audit_anchor(folder)
    initialize_signed_transaction_audit_anchor(folder)

    upsert_transaction(folder, {
        "case_number": "TEST-0001",
        "checkpoint_id": "ACP-1234567890ABCDEF",
        "chain_id": 84532,
        "transaction_hash": "0xSIMULATED123",
        "block_number": 123456,
        "receipt_status": 1,
        "confirmation_status": "MINED"
    })

    add_verification(folder, {
        "case_number": "TEST-0001",
        "checkpoint_id": "ACP-1234567890ABCDEF",
        "status": "ANCHORED_VALID"
    })

    result = list_transactions(folder)

    assert result["total"] == 1
    assert len(result["verification_history"]) == 1

    print("PASS: Transaction saved and retrieved")
    print("PASS: Verification history saved")
    print("PASS: Real registry untouched")
