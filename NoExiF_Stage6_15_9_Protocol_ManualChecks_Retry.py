import json
import subprocess
import time
import uuid

import pywintypes
import win32file
import win32pipe

PIPE = r"\\.\pipe\NoExiF.PrivilegedForensics.v1"
WAIT_SECONDS = 10
READ_SECONDS = 7

def connect_pipe():
    deadline = time.monotonic() + WAIT_SECONDS
    last_error = None
    while time.monotonic() < deadline:
        try:
            win32pipe.WaitNamedPipe(PIPE, 500)
            handle = win32file.CreateFile(
                PIPE,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            win32pipe.SetNamedPipeHandleState(
                handle,
                win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_NOWAIT,
                None,
                None,
            )
            return handle
        except pywintypes.error as exc:
            last_error = exc
            time.sleep(0.15)
    raise RuntimeError(f"Could not connect to named pipe within {WAIT_SECONDS}s: {last_error}")

def transact(payload):
    handle = connect_pipe()
    try:
        if isinstance(payload, bytes):
            raw = payload
        else:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        win32file.WriteFile(handle, raw + b"\n")
        deadline = time.monotonic() + READ_SECONDS
        received = bytearray()
        while time.monotonic() < deadline:
            try:
                _, chunk = win32file.ReadFile(handle, 65536)
                if chunk:
                    received.extend(chunk)
                    if b"\n" in received:
                        line = bytes(received).split(b"\n", 1)[0]
                        return json.loads(line.decode("utf-8"))
            except pywintypes.error as exc:
                # ERROR_NO_DATA (232) and ERROR_MORE_DATA (234) are expected
                # while a byte-mode, nonblocking pipe has no complete data yet.
                if exc.winerror not in (2, 109, 232, 234):
                    raise
                time.sleep(0.05)
        raise TimeoutError(f"No complete response within {READ_SECONDS}s; received={bytes(received)!r}")
    finally:
        win32file.CloseHandle(handle)

def make_request(**overrides):
    request = {
        "protocol_version": 1,
        "request_id": uuid.uuid4().hex,
        "operation": "system_summary",
        "arguments": {},
    }
    request.update(overrides)
    return request

def check(name, payload, expected_id, expected_operation="system_summary"):
    try:
        response = transact(payload)
        valid = (
            isinstance(response, dict)
            and response.get("status") == "REJECTED"
            and response.get("operation") == expected_operation
            and response.get("request_id") == expected_id
        )
        print(
            f"{name}: {'PASS' if valid else 'FAIL'} "
            f"status={response.get('status')} "
            f"operation={response.get('operation')} "
            f"request_id={response.get('request_id')} "
            f"error={response.get('error')}"
        )
        return valid
    except Exception as exc:
        print(f"{name}: ERROR {type(exc).__name__}: {exc}")
        return False

def main():
    print("Stage 6.15.9 protocol validation (connection retry enabled)")
    results = []

    request = make_request(protocol_version=999)
    results.append(check("invalid_protocol_version", request, request["request_id"]))

    results.append(check(
        "malformed_json",
        b'{"protocol_version":',
        "unknown",
        "unknown",
    ))

    request = make_request()
    del request["request_id"]
    results.append(check("missing_request_id", request, "unknown"))

    request = make_request()
    request["unexpected"] = True
    results.append(check("unexpected_top_level_field", request, request["request_id"]))

    request = make_request(arguments={"unexpected": "value"})
    results.append(check("unexpected_argument", request, request["request_id"]))

    for index in range(1, 4):
        request = make_request(protocol_version=999)
        results.append(check(f"repeated_invalid_{index}", request, request["request_id"]))

    print("\nSERVICE_STATUS:")
    status = subprocess.run(
        ["sc.exe", "query", "NoExiFPrivilegedForensics"],
        capture_output=True,
        text=True,
        check=False,
    )
    print(status.stdout.strip())
    running = "STATE" in status.stdout and "RUNNING" in status.stdout
    print(f"\nSUMMARY: {sum(results)}/{len(results)} protocol checks passed; service_running={running}")
    if not all(results) or not running:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
