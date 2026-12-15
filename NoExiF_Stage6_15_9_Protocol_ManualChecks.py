import json
import time
import uuid
import subprocess

import pywintypes
import win32file
import win32pipe

PIPE = r"\\.\pipe\NoExiF.PrivilegedForensics.v1"

def send(payload: bytes) -> dict:
    win32pipe.WaitNamedPipe(PIPE, 5000)
    handle = win32file.CreateFile(
        PIPE,
        win32file.GENERIC_READ | win32file.GENERIC_WRITE,
        0, None, win32file.OPEN_EXISTING, 0, None
    )
    try:
        win32pipe.SetNamedPipeHandleState(
            handle,
            win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_NOWAIT,
            None, None
        )
        win32file.WriteFile(handle, payload + b"\n")
        received = bytearray()
        deadline = time.monotonic() + 7
        while b"\n" not in received and time.monotonic() < deadline:
            try:
                _, chunk = win32file.ReadFile(handle, 4096)
                if chunk:
                    received.extend(chunk)
            except pywintypes.error as exc:
                if exc.winerror in (232, 234):
                    time.sleep(0.025)
                    continue
                raise
        if b"\n" not in received:
            raise TimeoutError("No complete response from service")
        return json.loads(bytes(received).split(b"\n", 1)[0].decode("utf-8"))
    finally:
        win32file.CloseHandle(handle)

def request(**changes):
    item = {
        "protocol_version": 1,
        "request_id": uuid.uuid4().hex,
        "operation": "system_summary",
        "arguments": {}
    }
    item.update(changes)
    return item

tests = [
    ("invalid_protocol_version", json.dumps(request(protocol_version=999)).encode()),
    ("malformed_json", b'{"protocol_version":'),
    ("missing_request_id", json.dumps({
        "protocol_version": 1,
        "operation": "system_summary",
        "arguments": {}
    }).encode()),
    ("unexpected_top_level_field", json.dumps(request(extra_field="unexpected")).encode()),
    ("unexpected_argument", json.dumps(request(arguments={"unexpected": True})).encode()),
]
for i in range(3):
    tests.append((
        f"repeated_invalid_{i+1}",
        json.dumps(request(protocol_version=999)).encode()
    ))

print("Running direct named-pipe protocol tests.")
for name, payload in tests:
    try:
        response = send(payload)
        print(
            f"{name}: status={response.get('status')} "
            f"operation={response.get('operation')} "
            f"request_id={response.get('request_id')} "
            f"error={response.get('error')}"
        )
    except Exception as exc:
        print(f"{name}: TEST_ERROR {type(exc).__name__}: {exc}")

print("\nSERVICE_STATUS:")
subprocess.run(
    ["sc.exe", "query", "NoExiFPrivilegedForensics"],
    check=False
)
