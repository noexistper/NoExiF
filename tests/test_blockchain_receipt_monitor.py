from types import SimpleNamespace

from backend.app import blockchain_receipt_monitor as monitor
from backend.app.blockchain_transaction_registry import (
    list_transactions,
    upsert_transaction,
    initialize_transaction_audit_anchor,
    initialize_signed_transaction_audit_anchor,
)

TX = "0x" + "a" * 64


class TransactionNotFound(Exception):
    pass


class FakeWeb3:
    def __init__(self, receipt=None, error=None, block_number=200):
        self.receipt = receipt
        self.error = error
        self.eth = SimpleNamespace(
            get_transaction_receipt=self.get_receipt,
            block_number=block_number,
        )

    def get_receipt(self, tx_hash):
        if self.error:
            raise self.error
        return self.receipt


def make_receipt(status=1, block=100):
    return SimpleNamespace(status=status, blockNumber=block)


def prepare_registry(tmp_path, chain_id=84532):
    initialize_transaction_audit_anchor(tmp_path)
    initialize_signed_transaction_audit_anchor(tmp_path)
    upsert_transaction(tmp_path, {
        "transaction_hash": TX,
        "case_number": "TEST-CASE-001",
        "checkpoint_id": "ACP-1234567890ABCDEF",
        "chain_id": chain_id,
        "status": "PENDING",
        "confirmations": 0,
    })
    return tmp_path


def make_connector(web3, chain_id=84532):
    return lambda: (None, web3, None, chain_id)


def get_record(root):
    return list_transactions(root)["records"][0]


def test_pending_transaction_remains_pending(tmp_path):
    root = prepare_registry(tmp_path)
    web3 = FakeWeb3(error=TransactionNotFound())
    result = monitor.refresh_pending_transactions(root, connector=make_connector(web3))
    record = get_record(root)
    assert result["pending"] == 1
    assert record["status"] == "PENDING"
    assert record["confirmation_status"] == "PENDING_RECEIPT"


def test_successful_receipt_is_mined(tmp_path):
    root = prepare_registry(tmp_path)
    web3 = FakeWeb3(receipt=make_receipt(), block_number=105)
    result = monitor.refresh_pending_transactions(
        root, connector=make_connector(web3), target_confirmations=12
    )
    record = get_record(root)
    assert result["updated"] == 1
    assert record["status"] == "MINED"
    assert record["confirmation_status"] == "CONFIRMING"
    assert record["confirmations"] == 6


def test_confirmation_threshold_is_reached(tmp_path):
    root = prepare_registry(tmp_path)
    web3 = FakeWeb3(receipt=make_receipt(), block_number=111)
    result = monitor.refresh_pending_transactions(
        root, connector=make_connector(web3), target_confirmations=12
    )
    record = get_record(root)
    assert result["confirmed"] == 1
    assert record["confirmation_status"] == "CONFIRMED"
    assert record["confirmations"] == 12


def test_failed_receipt_is_recorded(tmp_path):
    root = prepare_registry(tmp_path)
    web3 = FakeWeb3(receipt=make_receipt(status=0), block_number=105)
    monitor.refresh_pending_transactions(
        root, connector=make_connector(web3), target_confirmations=12
    )
    record = get_record(root)
    assert record["status"] == "FAILED"
    assert record["confirmation_status"] == "MINED_FAILED"
    assert record["receipt_status"] == 0


def test_rpc_error_does_not_fake_pending_receipt(tmp_path):
    root = prepare_registry(tmp_path)
    web3 = FakeWeb3(error=ConnectionError("RPC unavailable"))
    result = monitor.refresh_pending_transactions(root, connector=make_connector(web3))
    record = get_record(root)
    assert result["errors"] == 1
    assert record["status"] == "PENDING"
    assert record["last_monitor_error"] == "ConnectionError"


def test_chain_id_mismatch_does_not_update_receipt(tmp_path):
    root = prepare_registry(tmp_path, chain_id=1)
    web3 = FakeWeb3(receipt=make_receipt())
    result = monitor.refresh_pending_transactions(
        root, connector=make_connector(web3, chain_id=84532)
    )
    record = get_record(root)
    assert result["errors"] == 1
    assert record["status"] == "PENDING"
    assert record["last_monitor_error"] == "CHAIN_ID_MISMATCH"
