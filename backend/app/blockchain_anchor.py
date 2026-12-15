"""Public-chain anchoring for NoExiF signed audit checkpoints.

Only a digest of the signed checkpoint is written on-chain. Case data, evidence,
case numbers, event contents and signing keys remain off-chain.
"""
from __future__ import annotations

import getpass
import json
import os
import re
from pathlib import Path
from typing import Any

from app import audit_trust_anchor
from app.blockchain_transaction_registry import upsert_transaction, add_verification

DEFAULT_CHAIN_ID = 84532  # Base Sepolia testnet
DEFAULT_RPC_URL = "https://sepolia.base.org"
ZERO32 = "0x" + "00" * 32

CONTRACT_ABI = [
    {
        "type": "function", "name": "anchorCheckpoint", "stateMutability": "nonpayable",
        "inputs": [
            {"name": "anchorId", "type": "bytes32"},
            {"name": "checkpointDigest", "type": "bytes32"},
        ], "outputs": [],
    },
    {
        "type": "function", "name": "getCheckpointDigest", "stateMutability": "view",
        "inputs": [{"name": "anchorId", "type": "bytes32"}],
        "outputs": [{"name": "", "type": "bytes32"}],
    },
]


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _anchor_root() -> Path:
    return audit_trust_anchor._default_anchor_root()


def _checkpoint_path(case_number: str, checkpoint_id: str, root: Path) -> Path:
    if not re.fullmatch(r"NOEXIF-\d{4}-\d{4}", case_number):
        raise ValueError("Invalid case number.")
    if not re.fullmatch(r"ACP-[A-F0-9]{16}", checkpoint_id):
        raise ValueError("Invalid checkpoint ID.")
    return root / "checkpoints" / case_number / f"{checkpoint_id}.json"


def _hex32(value: bytes) -> str:
    encoded = value.hex()
    return encoded if encoded.startswith("0x") else "0x" + encoded


def _ids(case_number: str, checkpoint_id: str, checkpoint: dict, Web3) -> tuple[str, str]:
    payload = checkpoint.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("Checkpoint payload is missing or invalid.")
    if payload.get("case_number") != case_number or payload.get("checkpoint_id") != checkpoint_id:
        raise ValueError("Checkpoint identity does not match the requested case and checkpoint.")
    digest = _hex32(Web3.keccak(_canonical_bytes(checkpoint)))
    anchor_id = _hex32(Web3.keccak(text=f"NOEXIF-AUDIT-CHECKPOINT|{case_number}|{checkpoint_id}"))
    return anchor_id, digest


def _load_wallet_key(root: Path) -> str:
    wallet_file = root / "blockchain_wallet.dpapi"
    if not wallet_file.is_file():
        raise ValueError(
            "Blockchain wallet is not configured. Run: "
            ".\\.venv\\Scripts\\python.exe -m app.blockchain_wallet_setup"
        )
    raw = audit_trust_anchor._dpapi_transform(wallet_file.read_bytes(), protect=False)
    key = raw.decode("ascii").strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", key):
        raise ValueError("Protected blockchain wallet key is invalid.")
    return key


def _connect():
    try:
        from web3 import Web3
    except ImportError as error:
        raise RuntimeError("web3 is not installed. Install it with: .\\.venv\\Scripts\\python.exe -m pip install web3") from error

    rpc_url = os.environ.get("NOEXIF_BLOCKCHAIN_RPC_URL", DEFAULT_RPC_URL).strip()
    contract_address = os.environ.get("NOEXIF_BLOCKCHAIN_CONTRACT_ADDRESS", "").strip()
    expected_chain_id = int(os.environ.get("NOEXIF_BLOCKCHAIN_CHAIN_ID", str(DEFAULT_CHAIN_ID)))
    if not Web3.is_address(contract_address):
        raise ValueError("Set NOEXIF_BLOCKCHAIN_CONTRACT_ADDRESS to the deployed NoExiF contract address.")
    web3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 20}))
    if not web3.is_connected():
        raise ConnectionError("Could not connect to the configured blockchain RPC endpoint.")
    actual_chain_id = web3.eth.chain_id
    if actual_chain_id != expected_chain_id:
        raise ValueError(f"Blockchain chain ID mismatch: expected {expected_chain_id}, received {actual_chain_id}.")
    contract = web3.eth.contract(address=Web3.to_checksum_address(contract_address), abi=CONTRACT_ABI)
    return Web3, web3, contract, expected_chain_id


def anchor_checkpoint_on_chain(
    case_number: str,
    checkpoint_id: str,
    *,
    anchor_root: Path | str | None = None,
) -> dict:
    """Publish a digest of an existing signed checkpoint to Base Sepolia (or configured EVM chain)."""
    root = Path(anchor_root) if anchor_root is not None else _anchor_root()
    path = _checkpoint_path(case_number, checkpoint_id, root)
    if not path.is_file():
        raise FileNotFoundError("Signed checkpoint was not found locally.")
    checkpoint = json.loads(path.read_text(encoding="utf-8"))
    Web3, web3, contract, chain_id = _connect()
    anchor_id, digest = _ids(case_number, checkpoint_id, checkpoint, Web3)

    existing = contract.functions.getCheckpointDigest(bytes.fromhex(anchor_id[2:])).call()
    existing_hex = Web3.to_hex(existing).lower()
    if existing_hex != ZERO32:
        if existing_hex == digest.lower():
            return {"status": "ALREADY_ANCHORED", "case_number": case_number,
                    "checkpoint_id": checkpoint_id, "checkpoint_digest": digest,
                    "anchor_id": anchor_id, "chain_id": chain_id}
        raise ValueError("ANCHOR_CONFLICT: this checkpoint ID is already anchored with a different digest.")

    root_key = _load_wallet_key(root)
    account = web3.eth.account.from_key(root_key)
    function = contract.functions.anchorCheckpoint(
        bytes.fromhex(anchor_id[2:]), bytes.fromhex(digest[2:])
    )
    nonce = web3.eth.get_transaction_count(account.address, "pending")
    gas_price = web3.eth.gas_price
    tx = function.build_transaction({
        "from": account.address,
        "nonce": nonce,
        "chainId": chain_id,
        "gas": 180000,
        "gasPrice": gas_price,
    })
    signed = account.sign_transaction(tx)
    raw_tx = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    tx_hash = web3.eth.send_raw_transaction(raw_tx)
    tx_hash_hex = Web3.to_hex(tx_hash)
    # Persist immediately after broadcast. If the RPC wait times out or the
    # backend restarts, the transaction hash remains available for later checks.
    pending_record = {
        "status": "PENDING",
        "confirmation_status": "PENDING_RECEIPT",
        "case_number": case_number,
        "checkpoint_id": checkpoint_id,
        "checkpoint_digest": digest,
        "anchor_id": anchor_id,
        "chain_id": chain_id,
        "transaction_hash": tx_hash_hex,
        "contract_address": contract.address,
        "receipt_status": None,
        "block_number": None,
        "confirmations": 0,
    }
    upsert_transaction(root, pending_record)
    try:
        receipt = web3.eth.wait_for_transaction_receipt(tx_hash, timeout=180)
    except Exception as error:
        # Leave the durable PENDING record in place for the refresh endpoint.
        pending_record["last_error"] = type(error).__name__
        upsert_transaction(root, pending_record)
        raise RuntimeError("Transaction was submitted; receipt is still pending. Check transaction history before retrying.") from error

    receipt_status = int(receipt.status)
    if receipt_status != 1:
        failed_record = dict(pending_record)
        failed_record.update({
            "status": "FAILED",
            "confirmation_status": "MINED_FAILED",
            "receipt_status": receipt_status,
            "block_number": int(receipt.blockNumber),
        })
        upsert_transaction(root, failed_record)
        raise RuntimeError("Blockchain transaction was mined but failed. Its failure receipt was saved in transaction history.")

    latest_block = int(web3.eth.block_number)
    block_number = int(receipt.blockNumber)
    confirmations = max(0, latest_block - block_number + 1)
    result = {
        "status": "ANCHORED",
        "case_number": case_number,
        "checkpoint_id": checkpoint_id,
        "checkpoint_digest": digest,
        "anchor_id": anchor_id,
        "chain_id": chain_id,
        "transaction_hash": tx_hash_hex,
        "block_number": block_number,
        "contract_address": contract.address,
        "explorer_url": f"https://sepolia.basescan.org/tx/{Web3.to_hex(tx_hash)}" if chain_id == DEFAULT_CHAIN_ID else None,
        "stored_on_chain": "Only the checkpoint digest and opaque anchor ID; no evidence or case details.",
        "receipt_status": receipt_status,
        "confirmation_status": "MINED",
        "confirmations": confirmations,
    }
    upsert_transaction(root, result)
    return result


def verify_checkpoint_on_chain(
    case_number: str,
    checkpoint_id: str,
    *,
    anchor_root: Path | str | None = None,
) -> dict:
    """Compare a local checkpoint digest (or missing-file state) with the public-chain commitment."""
    root = Path(anchor_root) if anchor_root is not None else _anchor_root()
    path = _checkpoint_path(case_number, checkpoint_id, root)
    Web3, web3, contract, chain_id = _connect()
    anchor_id = _hex32(Web3.keccak(text=f"NOEXIF-AUDIT-CHECKPOINT|{case_number}|{checkpoint_id}"))
    on_chain = contract.functions.getCheckpointDigest(bytes.fromhex(anchor_id[2:])).call()
    on_chain_hex = Web3.to_hex(on_chain).lower()
    if on_chain_hex == ZERO32:
        return {"status": "NOT_ANCHORED", "case_number": case_number,
                "checkpoint_id": checkpoint_id, "anchor_id": anchor_id, "chain_id": chain_id}
    if not path.is_file():
        return {"status": "ANCHORED_LOCAL_CHECKPOINT_MISSING", "case_number": case_number,
                "checkpoint_id": checkpoint_id, "anchor_id": anchor_id,
                "on_chain_digest": on_chain_hex, "chain_id": chain_id}

    checkpoint = json.loads(path.read_text(encoding="utf-8"))
    actual_anchor_id, local_digest = _ids(case_number, checkpoint_id, checkpoint, Web3)
    if actual_anchor_id.lower() != anchor_id.lower():
        raise ValueError("Local checkpoint identity does not match the requested anchor.")
    matches = local_digest.lower() == on_chain_hex
    result = {
        "status": "ANCHORED_VALID" if matches else "ANCHORED_DIGEST_MISMATCH",
        "case_number": case_number,
        "checkpoint_id": checkpoint_id,
        "signature_digest_matches_chain": matches,
        "local_digest": local_digest,
        "on_chain_digest": on_chain_hex,
        "anchor_id": anchor_id,
        "chain_id": chain_id,
    }
    add_verification(root, result)
    return result
