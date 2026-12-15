import pytest

from app.privileged_forensics_core import (
    ALLOWED_OPERATIONS,
    RequestRejected,
    build_request,
    dispatch,
    validate_request,
)


def test_allowlist_is_narrow_and_read_only():
    assert ALLOWED_OPERATIONS == {"system_summary", "process_inventory"}
    assert "execute_command" not in ALLOWED_OPERATIONS


def test_build_request_has_required_envelope():
    request = build_request("system_summary")
    assert validate_request(request) is request
    assert request["arguments"] == {}


@pytest.mark.parametrize("operation", ["shell", "powershell", "read_file", "write_file", "registry_write", "unknown"])
def test_disallowed_operations_are_rejected(operation):
    request = build_request("system_summary")
    request["operation"] = operation
    with pytest.raises(RequestRejected):
        validate_request(request)


def test_arguments_are_not_accepted():
    request = build_request("system_summary")
    request["arguments"] = {"command": "whoami"}
    with pytest.raises(RequestRejected):
        validate_request(request)


def test_process_inventory_dispatch_uses_injected_collector():
    request = build_request("process_inventory")
    response = dispatch(request, process_collector=lambda: [{"pid": 4, "image_name": "System"}])
    assert response["status"] == "OK"
    assert response["request_id"] == request["request_id"]
    assert response["result"] == [{"pid": 4, "image_name": "System"}]


def test_collector_result_is_bounded():
    request = build_request("process_inventory")
    with pytest.raises(RuntimeError):
        dispatch(request, process_collector=lambda: [{}] * 2049)
