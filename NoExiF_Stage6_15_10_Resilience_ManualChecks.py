import json
import subprocess
import time
import uuid
from pathlib import Path

import pywintypes
import win32file
import win32pipe

PIPE = r"\\.\pipe\NoExiF.PrivilegedForensics.v1"
AUDIT = Path(r"C:\ProgramData\NoExiF\PrivilegedForensics\service_audit.jsonl")

def connect(timeout=12):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            win32pipe.WaitNamedPipe(PIPE, 500)
            handle = win32file.CreateFile(
                PIPE,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0, None, win32file.OPEN_EXISTING, 0, None
            )
            win32pipe.SetNamedPipeHandleState(
                handle,
                win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_NOWAIT,
                None, None
            )
            return handle
        except pywintypes.error as exc:
            last_error = exc
            time.sleep(0.15)
    raise RuntimeError(f"Named pipe did not become available: {last_error}")

def valid_request():
    request_id = uuid.uuid4().hex
    payload = {
        "protocol_version": 1,
        "request_id": request_id,
        "operation": "system_summary",
        "arguments": {},
    }
    handle = connect()
    try:
        win32file.WriteFile(handle, json.dumps(payload, separators=(",", ":")).encode() + b"\n")
        deadline = time.monotonic() + 8
        received = bytearray()
        while time.monotonic() < deadline:
            try:
                _, chunk = win32file.ReadFile(handle, 65536)
                if chunk:
                    received.extend(chunk)
                    if b"\n" in received:
                        response = json.loads(bytes(received).split(b"\n", 1)[0].decode())
                        return request_id, response
            except pywintypes.error as exc:
                if exc.winerror not in (2, 109, 232, 234):
                    raise
                time.sleep(0.05)
        raise TimeoutError(f"No response; received={bytes(received)!r}")
    finally:
        win32file.CloseHandle(handle)

def service_running():
    result = subprocess.run(
        ["sc.exe", "query", "NoExiFPrivilegedForensics"],
        capture_output=True, text=True, check=False
    )
    print(result.stdout.strip())
    return "STATE" in result.stdout and "RUNNING" in result.stdout

def main():
    print("Stage 6.15.10 resilience checks")
    if not AUDIT.exists():
        raise SystemExit(f"Audit file not found: {AUDIT}")
    before = AUDIT.stat().st_size
    before_lines = sum(1 for _ in AUDIT.open("r", encoding="utf-8"))

    print("\n1. Simulating client disconnect during an incomplete request...")
    handle = connect()
    try:
        partial = b'{"protocol_version":1,"request_id":"interrupted-'
        win32file.WriteFile(handle, partial)
        print(f"Partial frame sent ({len(partial)} bytes); closing client without newline.")
    finally:
        win32file.CloseHandle(handle)

    time.sleep(1.0)

    print("\n2. Checking service recovery with a fresh valid request...")
    request_id, response = valid_request()
    valid = (
        response.get("status") == "OK"
        and response.get("operation") == "system_summary"
        and response.get("request_id") == request_id
        and isinstance(response.get("result"), dict)
    )
    print(
        f"fresh_request: {'PASS' if valid else 'FAIL'} "
        f"status={response.get('status')} "
        f"operation={response.get('operation')} "
        f"request_id={response.get('request_id')}"
    )

    print("\n3. Checking audit continuity...")
    after = AUDIT.stat().st_size
    after_lines = sum(1 for _ in AUDIT.open("r", encoding="utf-8"))
    audit_ok = after >= before and after_lines >= before_lines
    print(
        f"audit_file: {'PASS' if audit_ok else 'FAIL'} "
        f"bytes_before={before} bytes_after={after} "
        f"lines_before={before_lines} lines_after={after_lines}"
    )

    print("\n4. Checking service state...")
    running = service_running()
    print(
        f"\nSUMMARY: fresh_request={valid}; "
        f"audit_continuity={audit_ok}; service_running={running}"
    )
    if not (valid and audit_ok and running):
        raise SystemExit(1)

if __name__ == "__main__":
    main()
