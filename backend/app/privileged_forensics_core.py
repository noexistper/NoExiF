"""Platform-neutral request validation and read-only operation dispatch."""
from __future__ import annotations

import platform
import socket
import time
import uuid
from typing import Any, Callable

PROTOCOL_VERSION = 1
MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_ITEMS = 2048
ALLOWED_OPERATIONS = frozenset({"system_summary", "process_inventory"})


class RequestRejected(ValueError):
    """Raised when a privileged-service request is not permitted."""


def validate_request(request: Any) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise RequestRejected("Request must be a JSON object.")
    if set(request) != {"protocol_version", "request_id", "operation", "arguments"}:
        raise RequestRejected("Request fields are invalid.")
    if request.get("protocol_version") != PROTOCOL_VERSION:
        raise RequestRejected("Unsupported protocol version.")
    request_id = request.get("request_id")
    try:
        uuid.UUID(hex=request_id)
    except (TypeError, ValueError, AttributeError):
        raise RequestRejected("Invalid request identifier.") from None
    operation = request.get("operation")
    if operation not in ALLOWED_OPERATIONS:
        raise RequestRejected("Operation is not allowlisted.")
    arguments = request.get("arguments")
    if not isinstance(arguments, dict) or arguments:
        raise RequestRejected("This operation accepts no arguments.")
    return request


def build_request(operation: str) -> dict[str, Any]:
    if operation not in ALLOWED_OPERATIONS:
        raise RequestRejected("Operation is not allowlisted.")
    return {
        "protocol_version": PROTOCOL_VERSION,
        "request_id": uuid.uuid4().hex,
        "operation": operation,
        "arguments": {},
    }


def collect_system_summary() -> dict[str, Any]:
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "collected_at_unix": int(time.time()),
    }


def dispatch(request: Any, *, process_collector: Callable[[], list[dict[str, Any]]] | None = None) -> dict[str, Any]:
    validated = validate_request(request)
    operation = validated["operation"]
    if operation == "system_summary":
        result: Any = collect_system_summary()
    elif operation == "process_inventory":
        if process_collector is None:
            from app.privileged_forensics_service import collect_process_inventory
            process_collector = collect_process_inventory
        result = process_collector()
        if not isinstance(result, list) or len(result) > MAX_RESPONSE_ITEMS:
            raise RuntimeError("Process collector returned an invalid result.")
    else:  # Defensive: validate_request already enforces the allowlist.
        raise RequestRejected("Operation is not allowlisted.")
    return {
        "protocol_version": PROTOCOL_VERSION,
        "request_id": validated["request_id"],
        "status": "OK",
        "operation": operation,
        "result": result,
    }
