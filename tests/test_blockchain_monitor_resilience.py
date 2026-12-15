import asyncio
from types import SimpleNamespace

from app.routers import blockchain_history as history
from backend.app import blockchain_receipt_monitor as monitor
from backend.app.blockchain_transaction_registry import (
    list_transactions,
    upsert_transaction,
    initialize_transaction_audit_anchor,
    initialize_signed_transaction_audit_anchor,
)

TX = "0x" + "b" * 64


class TransactionNotFound(Exception):
    pass


def seed(root):
    initialize_transaction_audit_anchor(root)
    initialize_signed_transaction_audit_anchor(root)
    upsert_transaction(root, {
        "transaction_hash": TX,
        "case_number": "TEST-CASE-RESILIENCE",
        "checkpoint_id": "ACP-1234567890ABCDEF",
        "chain_id": 84532,
        "status": "PENDING",
        "confirmations": 0,
    })


def record(root):
    return list_transactions(root)["records"][0]


def connector_for(web3):
    return lambda: (None, web3, None, 84532)


def test_transient_receipt_rpc_error_retries_and_recovers(tmp_path):
    seed(tmp_path)
    calls = {"receipt": 0}

    def get_receipt(_):
        calls["receipt"] += 1
        if calls["receipt"] == 1:
            raise ConnectionError("temporary outage")
        return SimpleNamespace(status=1, blockNumber=100)

    web3 = SimpleNamespace(eth=SimpleNamespace(get_transaction_receipt=get_receipt, block_number=105))
    delays = []
    result = monitor.refresh_pending_transactions(
        tmp_path, connector=connector_for(web3), rpc_retry_attempts=3,
        retry_base_delay=0.1, retry_max_delay=1, sleep=delays.append,
    )
    assert calls["receipt"] == 2
    assert delays == [0.1]
    assert result["updated"] == 1
    assert record(tmp_path)["status"] == "MINED"


def test_retry_limit_records_error_without_changing_transaction_state(tmp_path):
    seed(tmp_path)
    calls = {"receipt": 0}

    def get_receipt(_):
        calls["receipt"] += 1
        raise TimeoutError("RPC timeout")

    web3 = SimpleNamespace(eth=SimpleNamespace(get_transaction_receipt=get_receipt, block_number=105))
    result = monitor.refresh_pending_transactions(
        tmp_path, connector=connector_for(web3), rpc_retry_attempts=2,
        retry_base_delay=0, retry_max_delay=0, sleep=lambda _: None,
    )
    assert calls["receipt"] == 2
    assert result["errors"] == 1
    assert record(tmp_path)["status"] == "PENDING"
    assert record(tmp_path)["last_monitor_error"] == "TimeoutError"


def test_malformed_receipt_is_not_written_to_registry(tmp_path):
    seed(tmp_path)
    web3 = SimpleNamespace(
        eth=SimpleNamespace(
            get_transaction_receipt=lambda _: SimpleNamespace(status=2, blockNumber=100),
            block_number=105,
        )
    )
    result = monitor.refresh_pending_transactions(
        tmp_path, connector=connector_for(web3), retry_base_delay=0,
        sleep=lambda _: None,
    )
    saved = record(tmp_path)
    assert result["errors"] == 1
    assert saved["status"] == "PENDING"
    assert saved.get("receipt_status") is None
    assert saved["last_monitor_error"] == "INVALID_RECEIPT"


def test_receipt_block_above_latest_block_is_rejected(tmp_path):
    seed(tmp_path)
    web3 = SimpleNamespace(
        eth=SimpleNamespace(
            get_transaction_receipt=lambda _: SimpleNamespace(status=1, blockNumber=106),
            block_number=105,
        )
    )
    result = monitor.refresh_pending_transactions(
        tmp_path, connector=connector_for(web3), retry_base_delay=0,
        sleep=lambda _: None,
    )
    assert result["errors"] == 1
    assert record(tmp_path)["status"] == "PENDING"
    assert record(tmp_path)["last_monitor_error"] == "INVALID_RECEIPT"


def test_connector_failure_retries_then_records_cycle_error(tmp_path):
    seed(tmp_path)
    calls = {"connector": 0}

    def connector():
        calls["connector"] += 1
        raise ConnectionError("RPC offline")

    result = monitor.refresh_pending_transactions(
        tmp_path, connector=connector, rpc_retry_attempts=2,
        retry_base_delay=0, retry_max_delay=0, sleep=lambda _: None,
    )
    assert calls["connector"] == 2
    assert result["errors"] == 1
    assert record(tmp_path)["status"] == "PENDING"
    assert record(tmp_path)["last_monitor_error"] == "ConnectionError"


def test_monitor_cycles_are_serialized(monkeypatch):
    active = {"now": 0, "maximum": 0}

    def fake_refresh(_root):
        return {"checked": 0}

    async def fake_to_thread(function, root):
        active["now"] += 1
        active["maximum"] = max(active["maximum"], active["now"])
        await asyncio.sleep(0.01)
        try:
            return function(root)
        finally:
            active["now"] -= 1

    monkeypatch.setattr(history, "refresh_pending_transactions", fake_refresh)
    monkeypatch.setattr(history.asyncio, "to_thread", fake_to_thread)

    async def run():
        await asyncio.gather(
            history._run_monitor_cycle("root-a"),
            history._run_monitor_cycle("root-b"),
        )

    asyncio.run(run())
    assert active["maximum"] == 1
