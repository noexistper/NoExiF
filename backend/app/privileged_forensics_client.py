"""Client for the Windows named-pipe privileged forensics service."""
from __future__ import annotations

import json
import sys

from app.privileged_forensics_core import build_request

PIPE_NAME = r"\\.\pipe\NoExiF.PrivilegedForensics.v1"
MAX_RESPONSE_BYTES = 1024 * 1024


def request_privileged_operation(operation: str, *, timeout_ms: int = 5000) -> dict:
    if sys.platform != "win32":
        raise RuntimeError("The privileged forensics service is available only on Windows.")
    try:
        import pywintypes
        import win32file
        import win32pipe
    except ImportError as exc:
        raise RuntimeError("pywin32 is required for the Windows named-pipe client.") from exc

    request = build_request(operation)
    payload = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
    try:
        win32pipe.WaitNamedPipe(PIPE_NAME, timeout_ms)
        handle = win32file.CreateFile(
            PIPE_NAME,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0,
            None,
            win32file.OPEN_EXISTING,
            0,
            None,
        )
    except pywintypes.error as exc:
        raise RuntimeError(f"Privileged forensics service is unavailable: {exc}") from exc

    try:
        # Non-blocking mode makes read polling bounded even if the service or
        # peer stops responding after connection.
        win32pipe.SetNamedPipeHandleState(handle, win32pipe.PIPE_NOWAIT, None, None)
        try:
            win32file.WriteFile(handle, payload)
        except pywintypes.error as exc:
            raise RuntimeError(f"Could not send privileged-service request: {exc}") from exc

        chunks: list[bytes] = []
        total = 0
        deadline = __import__("time").monotonic() + (timeout_ms / 1000.0)
        while True:
            if __import__("time").monotonic() >= deadline:
                raise RuntimeError("Timed out waiting for privileged-service response.")
            try:
                _, chunk = win32file.ReadFile(handle, 4096)
                if chunk:
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        raise RuntimeError("Privileged service response exceeded the size limit.")
                    chunks.append(chunk)
                    if b"\n" in chunk:
                        break
                else:
                    raise RuntimeError("Privileged service closed the response unexpectedly.")
            except pywintypes.error as exc:
                if exc.winerror == 232:  # ERROR_NO_DATA in non-blocking mode
                    __import__("time").sleep(0.025)
                    continue
                raise RuntimeError(f"Could not read privileged-service response: {exc}") from exc
        raw = b"".join(chunks).split(b"\n", 1)[0]
        response = json.loads(raw.decode("utf-8"))
    finally:
        win32file.CloseHandle(handle)

    if not isinstance(response, dict):
        raise RuntimeError("Privileged service returned a non-object response.")
    if response.get("protocol_version") != 1:
        raise RuntimeError("Privileged service returned an unsupported protocol version.")
    if response.get("request_id") != request["request_id"]:
        raise RuntimeError("Privileged service returned an invalid request identifier.")
    if response.get("operation") != operation:
        raise RuntimeError("Privileged service returned an unexpected operation.")
    if response.get("status") != "OK" or "result" not in response:
        raise RuntimeError("Privileged service rejected the operation or returned an invalid result.")
    return response
