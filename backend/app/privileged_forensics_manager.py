"""Case-linked orchestration for the allowlisted privileged forensics service.

The manager accepts only structured, read-only service responses. It stores each
collection as an ordinary NoExiF forensic test and records provenance plus a
SHA-256 digest of the canonical result payload.
"""
from __future__ import annotations

import hashlib
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from app.case_manager import record_audit_event
from app.test_manager import create_test, save_test_results
from app.privileged_forensics_core import ALLOWED_OPERATIONS
from app.privileged_forensics_client import request_privileged_operation


def _validate_result(operation: str, result: Any) -> None:
    if operation == "system_summary":
        required = {"hostname", "platform", "system", "release", "version", "machine", "collected_at_unix"}
        if not isinstance(result, dict) or not required.issubset(result):
            raise ValueError("Privileged system summary has an invalid schema.")
        for key in ("hostname", "platform", "system", "release", "version", "machine"):
            if not isinstance(result[key], str) or not result[key]:
                raise ValueError(f"Privileged system summary field {key!r} is invalid.")
        if isinstance(result["collected_at_unix"], bool) or not isinstance(result["collected_at_unix"], int):
            raise ValueError("Privileged system summary timestamp is invalid.")
        return

    if operation == "process_inventory":
        if not isinstance(result, list) or len(result) > 2048:
            raise ValueError("Privileged process inventory has an invalid size or type.")
        for item in result:
            if not isinstance(item, dict) or set(item) != {"pid", "parent_pid", "image_name"}:
                raise ValueError("Privileged process inventory entry has an invalid schema.")
            for key in ("pid", "parent_pid"):
                if isinstance(item[key], bool) or not isinstance(item[key], int) or item[key] < 0:
                    raise ValueError(f"Privileged process inventory field {key!r} is invalid.")
            if not isinstance(item["image_name"], str) or not item["image_name"] or len(item["image_name"]) > 260:
                raise ValueError("Privileged process image name is invalid.")
        return

    raise ValueError("Operation is not allowlisted.")


def collect_privileged_case_operation(
    *,
    case_dir: str | Path,
    operation: str,
    investigator: str = "Unassigned",
    requester: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Collect one allowlisted privileged operation into a case test folder."""
    if operation not in ALLOWED_OPERATIONS:
        raise ValueError("Operation is not allowlisted.")

    request_operation = requester or request_privileged_operation
    response = request_operation(operation)
    if not isinstance(response, dict):
        raise ValueError("Privileged service response must be an object.")
    if response.get("protocol_version") != 1 or response.get("status") != "OK":
        raise ValueError("Privileged service did not return a successful protocol response.")
    if response.get("operation") != operation:
        raise ValueError("Privileged service returned an unexpected operation.")
    request_id = response.get("request_id")
    if not isinstance(request_id, str) or len(request_id) != 32:
        raise ValueError("Privileged service returned an invalid request identifier.")

    result = response.get("result")
    _validate_result(operation, result)

    collected_at = datetime.now(timezone.utc).isoformat()
    canonical_result = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    result_sha256 = hashlib.sha256(canonical_result.encode("utf-8")).hexdigest()

    collection = {
        "schema_version": 1,
        "collection_type": "privileged_read_only_inventory",
        "operation": operation,
        "request_id": request_id,
        "collected_at_utc": collected_at,
        "backend_host": platform.node(),
        "backend_platform": platform.platform(),
        "investigator": investigator,
        "integrity": {
            "algorithm": "SHA-256",
            "canonicalization": "UTF-8 JSON, sorted keys, compact separators, ensure_ascii=false",
            "result_sha256": result_sha256,
        },
        "result": result,
    }

    case_path = Path(case_dir).resolve()
    test = create_test(
        case_dir=case_path,
        test_name=f"Privileged {operation.replace('_', ' ')}",
        forensic_area="Privileged read-only system inventory",
        investigator=investigator,
    )
    saved = save_test_results(
        case_dir=case_path,
        test_dir=test["test_path"],
        results=collection,
        investigator=investigator,
    )
    record_audit_event(
        case_dir=case_path,
        action="PRIVILEGED_COLLECTION_RECORDED",
        actor=investigator,
        details={
            "test_id": test["test_id"],
            "operation": operation,
            "request_id": request_id,
            "result_sha256": result_sha256,
            "integrity_algorithm": "SHA-256",
        },
    )

    return {
        "case_collection_status": "recorded",
        "operation": operation,
        "request_id": request_id,
        "test_id": test["test_id"],
        "test_path": test["test_path"],
        "results_file": saved["results_file"],
        "report_file": saved["report_file"],
        "result_sha256": result_sha256,
        "item_count": len(result) if isinstance(result, list) else 1,
    }
