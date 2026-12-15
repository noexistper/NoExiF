"""Run Stage 6.10 controlled audit tests in a disposable trust-anchor directory.

This script never opens the user's live %LOCALAPPDATA%\\NoExiF\\TrustAnchor.
It uses a synthetic transaction identifier and does not contact any blockchain.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.blockchain_audit_verifier import verify_blockchain_audit_bundle  # noqa: E402
from app.blockchain_transaction_registry import (  # noqa: E402
    _registry_path,
    initialize_transaction_audit_anchor,
    upsert_transaction,
)


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def run_test(workspace: Path) -> dict:
    workspace = workspace.expanduser().resolve()
    if workspace.exists() and any(workspace.iterdir()):
        raise ValueError(f"Refusing to use a non-empty workspace: {workspace}")
    workspace.mkdir(parents=True, exist_ok=True)

    # Explicit baseline creation is isolated to this disposable workspace.
    initialized = initialize_transaction_audit_anchor(workspace)
    _expect(initialized.get("initialized") is True, "Signed audit baseline was not initialized.")
    baseline = verify_blockchain_audit_bundle(workspace)
    _expect(baseline.get("valid") is True, "Fresh signed baseline did not verify.")

    synthetic_hash = "0x" + "a" * 64
    inserted = upsert_transaction(workspace, {
        "transaction_hash": synthetic_hash,
        "checkpoint_id": "ACP-STAGE610-SYNTHETIC",
        "chain_id": 84532,
        "status": "PENDING",
        "test_marker": "STAGE6_10_SYNTHETIC_ONLY",
    })
    _expect(inserted.get("transaction_hash") == synthetic_hash, "Synthetic transaction was not recorded.")

    after_write = verify_blockchain_audit_bundle(workspace)
    _expect(after_write.get("valid") is True, "Audit failed after a valid synthetic write.")
    _expect(after_write.get("registry_verification", {}).get("entries_checked") == 1,
            "Expected exactly one audited synthetic event.")

    registry_path = _registry_path(workspace)
    original_registry = registry_path.read_bytes()
    registry_data = json.loads(original_registry.decode("utf-8"))
    registry_data["audit_history"][0]["after_record"]["test_marker"] = "TAMPERED"
    registry_path.write_text(json.dumps(registry_data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    tampered = verify_blockchain_audit_bundle(workspace)
    _expect(tampered.get("valid") is False, "Verifier did not reject tampered audit data.")
    _expect(any(item.get("code") == "EVENT_HASH_MISMATCH" for item in tampered.get("errors", [])),
            "Tampering was rejected for an unexpected reason.")

    # Restore the exact bytes captured before the controlled tamper test.
    registry_path.write_bytes(original_registry)
    restored = verify_blockchain_audit_bundle(workspace)
    _expect(restored.get("valid") is True, "Exact registry restoration did not verify.")

    return {
        "format": "NOEXIF_STAGE6_10_CONTROLLED_AUDIT_TEST",
        "version": 1,
        "passed": True,
        "mode": "ISOLATED_SYNTHETIC_NO_BLOCKCHAIN_NETWORK",
        "workspace": str(workspace),
        "checks": {
            "signed_baseline_valid": True,
            "synthetic_transaction_recorded": True,
            "signed_head_advanced": after_write.get("signed_head", {}).get("sequence") == 1,
            "tampering_detected": True,
            "exact_restore_valid": True,
        },
        "tamper_detection_code": "EVENT_HASH_MISMATCH",
        "final_verification": restored,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated Stage 6.10 blockchain audit tests.")
    parser.add_argument("--workspace", help="Optional empty directory to retain test artifacts")
    args = parser.parse_args()

    if args.workspace:
        report = run_test(Path(args.workspace))
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    with tempfile.TemporaryDirectory(prefix="noexif-stage6-10-") as temp:
        report = run_test(Path(temp))
        # Do not return a path to a workspace that is deleted immediately.
        report["workspace"] = "TEMPORARY_WORKSPACE_REMOVED_AFTER_SUCCESS"
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        raise SystemExit(1)
