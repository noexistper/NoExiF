"""Windows LocalSystem service exposing a narrow, ACL-protected named pipe.

Only read-only inventory operations are implemented in this first release.
No shell, PowerShell, arbitrary path, or arbitrary command interface exists.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import sys
import tempfile
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path
from typing import Any

from app.privileged_forensics_core import MAX_REQUEST_BYTES, dispatch

PIPE_NAME = r"\\.\pipe\NoExiF.PrivilegedForensics.v1"
CONFIG_PATH = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "NoExiF" / "PrivilegedForensics" / "service.json"
AUDIT_PATH = CONFIG_PATH.parent / "service_audit.jsonl"
AUDIT_HEAD_PATH = CONFIG_PATH.parent / "service_audit.head.json"
AUDIT_FORMAT_VERSION = 1
_AUDIT_LOCK = threading.RLock()
LOGGER = logging.getLogger("NoExiF.PrivilegedForensics")


def collect_process_inventory() -> list[dict[str, Any]]:
    """Enumerate process IDs and image names using Toolhelp32 (read-only)."""
    if sys.platform != "win32":
        raise RuntimeError("Process inventory is Windows-only.")

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot = kernel32.CreateToolhelp32Snapshot
    snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    snapshot.restype = wintypes.HANDLE
    first = kernel32.Process32FirstW
    first.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    first.restype = wintypes.BOOL
    nxt = kernel32.Process32NextW
    nxt.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    nxt.restype = wintypes.BOOL
    close = kernel32.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL

    invalid_handle = ctypes.c_void_p(-1).value
    handle = snapshot(0x00000002, 0)
    if handle == invalid_handle:
        raise ctypes.WinError(ctypes.get_last_error())
    entries: list[dict[str, Any]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = first(handle, ctypes.byref(entry))
        while ok and len(entries) < 2048:
            entries.append({"pid": int(entry.th32ProcessID), "parent_pid": int(entry.th32ParentProcessID), "image_name": str(entry.szExeFile)})
            ok = nxt(handle, ctypes.byref(entry))
    finally:
        close(handle)
    return entries


def _load_config() -> dict[str, str]:
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    sid = config.get("client_sid") if isinstance(config, dict) else None
    if not isinstance(sid, str) or not sid.startswith("S-1-"):
        raise RuntimeError("Privileged service client SID is missing or invalid.")
    return {"client_sid": sid}


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _atomic_write_head(head: dict[str, Any]) -> None:
    AUDIT_HEAD_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = _canonical_json(head) + b"\n"
    fd, temporary = tempfile.mkstemp(prefix=".service_audit_head_", suffix=".tmp", dir=str(AUDIT_HEAD_PATH.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, AUDIT_HEAD_PATH)
        # Best-effort directory metadata flush; Windows may not support opening directories.
        try:
            directory_fd = os.open(str(AUDIT_HEAD_PATH.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            pass
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _read_audit_state() -> tuple[bytes, dict[str, Any]]:
    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    raw = AUDIT_PATH.read_bytes() if AUDIT_PATH.exists() else b""
    if not AUDIT_HEAD_PATH.exists():
        # Preserve and pin all pre-existing unchained records as an immutable legacy prefix.
        legacy_hash = hashlib.sha256(raw).hexdigest()
        head = {"format_version": AUDIT_FORMAT_VERSION, "legacy_bytes": len(raw),
                "legacy_sha256": legacy_hash, "sequence": 0, "head_hash": legacy_hash}
        _atomic_write_head(head)
        return raw, head

    try:
        head = json.loads(AUDIT_HEAD_PATH.read_text(encoding="utf-8"))
        if not isinstance(head, dict) or head.get("format_version") != AUDIT_FORMAT_VERSION:
            raise ValueError("Unsupported audit checkpoint format.")
        legacy_bytes = head.get("legacy_bytes")
        sequence = head.get("sequence")
        if not isinstance(legacy_bytes, int) or legacy_bytes < 0 or not isinstance(sequence, int) or sequence < 0:
            raise ValueError("Invalid audit checkpoint counters.")
        if len(raw) < legacy_bytes:
            raise ValueError("Audit log was truncated before its legacy baseline.")
        legacy_prefix = raw[:legacy_bytes]
        if hashlib.sha256(legacy_prefix).hexdigest() != head.get("legacy_sha256"):
            raise ValueError("Legacy audit history integrity check failed.")
        previous_hash = head.get("legacy_sha256")
        chained_lines = raw[legacy_bytes:]
        if chained_lines and not chained_lines.endswith(b"\n"):
            raise ValueError("Audit log ends with an incomplete record.")
        lines = chained_lines.splitlines() if chained_lines else []
        if len(lines) != sequence:
            raise ValueError("Audit record count does not match the protected checkpoint.")
        for expected_sequence, line in enumerate(lines, start=1):
            event = json.loads(line.decode("utf-8"))
            if not isinstance(event, dict):
                raise ValueError("Audit event is not an object.")
            supplied_hash = event.pop("event_hash", None)
            if event.get("sequence") != expected_sequence or event.get("previous_hash") != previous_hash:
                raise ValueError("Audit sequence or hash-chain link is invalid.")
            calculated_hash = hashlib.sha256(_canonical_json(event)).hexdigest()
            if supplied_hash != calculated_hash:
                raise ValueError("Audit event hash mismatch.")
            previous_hash = supplied_hash
        if previous_hash != head.get("head_hash"):
            raise ValueError("Audit head does not match the protected checkpoint.")
        return raw, head
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise RuntimeError(f"Privileged service audit integrity failure: {exc}") from exc


def _verify_audit_integrity() -> dict[str, Any]:
    with _AUDIT_LOCK:
        raw, head = _read_audit_state()
        return {"valid": True, "legacy_bytes": head["legacy_bytes"],
                "chained_events": head["sequence"], "head_hash": head["head_hash"],
                "audit_bytes": len(raw)}


def audit_integrity_report(audit_path: Path | str | None = None,
                           head_path: Path | str | None = None) -> dict[str, Any]:
    """Read-only, structured verification of the service audit log and checkpoint.

    This function never creates, repairs, truncates, or rewrites either source file.
    """
    log_path = Path(audit_path) if audit_path is not None else AUDIT_PATH
    checkpoint_path = Path(head_path) if head_path is not None else AUDIT_HEAD_PATH
    report: dict[str, Any] = {
        "status": "UNAVAILABLE", "valid": False, "failure_code": None,
        "first_failing_event": None, "message": "Audit evidence is unavailable.",
        "legacy_bytes": None, "chained_events": None, "audit_bytes": None,
        "head_hash": None, "audit_sha256": None, "checkpoint_sha256": None,
        "audit_path": str(log_path), "checkpoint_path": str(checkpoint_path),
    }

    def fail(status: str, code: str, message: str, event: int | None = None) -> dict[str, Any]:
        report.update(status=status, valid=False, failure_code=code,
                      first_failing_event=event, message=message)
        return report

    try:
        raw = log_path.read_bytes()
        checkpoint_raw = checkpoint_path.read_bytes()
    except FileNotFoundError as exc:
        missing = Path(exc.filename) if exc.filename else None
        return fail("UNAVAILABLE", "EVIDENCE_FILE_MISSING",
                    f"Required audit evidence file is missing: {missing or exc}")
    except OSError as exc:
        return fail("UNAVAILABLE", "EVIDENCE_READ_ERROR",
                    f"Could not read audit evidence: {type(exc).__name__}: {exc}")

    report["audit_bytes"] = len(raw)
    report["audit_sha256"] = hashlib.sha256(raw).hexdigest()
    report["checkpoint_sha256"] = hashlib.sha256(checkpoint_raw).hexdigest()
    try:
        head = json.loads(checkpoint_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return fail("CORRUPTED", "CHECKPOINT_INVALID", f"Audit checkpoint is not valid UTF-8 JSON: {exc}")
    if not isinstance(head, dict) or head.get("format_version") != AUDIT_FORMAT_VERSION:
        return fail("CORRUPTED", "CHECKPOINT_FORMAT_INVALID", "Unsupported or invalid audit checkpoint format.")
    legacy_bytes = head.get("legacy_bytes")
    sequence = head.get("sequence")
    if (not isinstance(legacy_bytes, int) or isinstance(legacy_bytes, bool) or legacy_bytes < 0
            or not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0):
        return fail("CORRUPTED", "CHECKPOINT_COUNTER_INVALID", "Audit checkpoint counters are invalid.")
    report["legacy_bytes"] = legacy_bytes
    report["chained_events"] = sequence
    report["head_hash"] = head.get("head_hash")
    if len(raw) < legacy_bytes:
        return fail("INCOMPLETE", "LEGACY_PREFIX_TRUNCATED", "Audit log is shorter than its pinned legacy prefix.")
    legacy_hash = hashlib.sha256(raw[:legacy_bytes]).hexdigest()
    if legacy_hash != head.get("legacy_sha256"):
        return fail("CORRUPTED", "LEGACY_PREFIX_HASH_MISMATCH", "Pinned legacy audit history has changed.")

    chained = raw[legacy_bytes:]
    if chained and not chained.endswith(b"\n"):
        return fail("INCOMPLETE", "FINAL_RECORD_INCOMPLETE", "Audit log ends with an incomplete chained record.", sequence or 1)
    lines = chained.splitlines() if chained else []
    if len(lines) < sequence:
        return fail("INCOMPLETE", "CHAIN_TRUNCATED", "Audit log is missing one or more checkpointed chained records.", len(lines) + 1)
    if len(lines) > sequence:
        return fail("CORRUPTED", "UNcheckpointED_RECORDS".upper(), "Audit log contains records not committed by the checkpoint.", sequence + 1)

    previous_hash = head.get("legacy_sha256")
    for expected, line in enumerate(lines, start=1):
        try:
            event = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return fail("CORRUPTED", "EVENT_JSON_INVALID", f"Chained audit event {expected} is invalid JSON: {exc}", expected)
        if not isinstance(event, dict):
            return fail("CORRUPTED", "EVENT_NOT_OBJECT", f"Chained audit event {expected} is not an object.", expected)
        supplied_hash = event.pop("event_hash", None)
        if event.get("sequence") != expected:
            return fail("CORRUPTED", "SEQUENCE_MISMATCH", f"Expected sequence {expected}; found {event.get('sequence')!r}.", expected)
        if event.get("previous_hash") != previous_hash:
            return fail("CORRUPTED", "CHAIN_LINK_MISMATCH", f"Previous-hash link is invalid at event {expected}.", expected)
        calculated = hashlib.sha256(_canonical_json(event)).hexdigest()
        if supplied_hash != calculated:
            return fail("CORRUPTED", "EVENT_HASH_MISMATCH", f"Event hash is invalid at event {expected}.", expected)
        previous_hash = supplied_hash
    if previous_hash != head.get("head_hash"):
        return fail("CORRUPTED", "HEAD_HASH_MISMATCH", "Final event hash does not match the protected checkpoint.", sequence or None)

    report.update(status="VALID", valid=True, failure_code=None,
                  first_failing_event=None, message="Audit log and checkpoint are consistent.")
    return report


def export_audit_evidence(destination: Path | str,
                          audit_path: Path | str | None = None,
                          head_path: Path | str | None = None) -> dict[str, Any]:
    """Copy available audit evidence without changing the source files."""
    import shutil

    log_path = Path(audit_path) if audit_path is not None else AUDIT_PATH
    checkpoint_path = Path(head_path) if head_path is not None else AUDIT_HEAD_PATH
    target = Path(destination)
    target.mkdir(parents=True, exist_ok=False)
    copied: list[dict[str, Any]] = []
    missing: list[str] = []
    for source in (log_path, checkpoint_path):
        if not source.is_file():
            missing.append(str(source))
            continue
        output = target / source.name
        shutil.copy2(source, output)
        digest = hashlib.sha256(output.read_bytes()).hexdigest()
        copied.append({"file": output.name, "source": str(source),
                       "bytes": output.stat().st_size, "sha256": digest})
    verification = audit_integrity_report(log_path, checkpoint_path)
    manifest = {
        "manifest_version": 1,
        "created_at_unix": int(time.time()),
        "source_verification": verification,
        "copied_files": copied,
        "missing_files": missing,
        "recovery_policy": "READ_ONLY_COPY_NO_REPAIR_OR_SOURCE_MODIFICATION",
    }
    manifest_path = target / "evidence_export_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest


def _append_audit(record: dict[str, Any]) -> None:
    with _AUDIT_LOCK:
        raw, head = _read_audit_state()
        event = dict(record)
        event["sequence"] = head["sequence"] + 1
        event["previous_hash"] = head["head_hash"]
        event_hash = hashlib.sha256(_canonical_json(event)).hexdigest()
        event["event_hash"] = event_hash
        line = _canonical_json(event) + b"\n"
        with AUDIT_PATH.open("ab") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
        new_head = dict(head)
        new_head["sequence"] = event["sequence"]
        new_head["head_hash"] = event_hash
        _atomic_write_head(new_head)


def _client_sid(pipe_handle: Any) -> str:
    import win32api
    import win32con
    import win32pipe
    import win32security

    win32security.ImpersonateNamedPipeClient(pipe_handle)
    try:
        token = win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True)
        try:
            user = win32security.GetTokenInformation(token, win32security.TokenUser)
            return win32security.ConvertSidToStringSid(user[0])
        finally:
            token.Close()
    finally:
        win32security.RevertToSelf()


class _ClientDisconnected(Exception):
    """Internal signal for a confirmed named-pipe client disconnect."""

    def __init__(self, winerror: int = 109) -> None:
        super().__init__(f"Named-pipe client disconnected (Win32 error {winerror}).")
        self.winerror = winerror


def _serve_pipe(stop_event: threading.Event, client_sid: str) -> None:
    """Serve one bounded request at a time using non-blocking pipe I/O.

    PIPE_NOWAIT plus monotonic deadlines prevents a connected client from
    holding the LocalSystem service indefinitely during connect or framing.
    """
    import pywintypes
    import win32file
    import win32pipe
    import win32security

    sddl = f"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{client_sid})"
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, win32security.SDDL_REVISION_1)
    security_attributes = pywintypes.SECURITY_ATTRIBUTES()
    security_attributes.SECURITY_DESCRIPTOR = descriptor
    ERROR_PIPE_LISTENING = 536
    ERROR_NO_DATA = 232
    ERROR_PIPE_CONNECTED = 535
    CONNECT_TIMEOUT_SECONDS = 5.0
    REQUEST_TIMEOUT_SECONDS = 5.0

    def confirm_client_connected(pipe_handle: Any) -> None:
        """Use PeekNamedPipe to distinguish an empty non-blocking pipe from a disconnect."""
        try:
            win32pipe.PeekNamedPipe(pipe_handle, 0)
        except pywintypes.error as peek_error:
            peek_winerror = getattr(peek_error, "winerror", None)
            if peek_winerror in (109, 233):  # ERROR_BROKEN_PIPE / ERROR_PIPE_NOT_CONNECTED
                raise _ClientDisconnected(peek_winerror) from peek_error
            if peek_winerror != ERROR_NO_DATA:
                raise
            # ERROR_NO_DATA from a non-blocking pipe is not, by itself, proof
            # that the peer has closed. The caller will retry until its deadline.

    try:
        while not stop_event.is_set():
            pipe = win32pipe.CreateNamedPipe(
                PIPE_NAME,
                win32pipe.PIPE_ACCESS_DUPLEX,
                win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_NOWAIT,
                4, 65536, 65536, 1000, security_attributes,
            )
            try:
                connect_deadline = time.monotonic() + CONNECT_TIMEOUT_SECONDS
                connected = False
                while not stop_event.is_set() and time.monotonic() < connect_deadline:
                    try:
                        win32pipe.ConnectNamedPipe(pipe, None)
                        connected = True
                        break
                    except pywintypes.error as exc:
                        if exc.winerror == ERROR_PIPE_CONNECTED:
                            connected = True
                            break
                        if exc.winerror not in (ERROR_PIPE_LISTENING, ERROR_NO_DATA):
                            raise
                        stop_event.wait(0.05)
                if not connected:
                    continue

                # Read the first client message before impersonation. Windows
                # requires a client message to have been read from the pipe
                # before ImpersonateNamedPipeClient can obtain its token.
                data = bytearray()
                request_id = "unknown"
                operation = "unknown"
                deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS
                framing_error = None
                while b"\n" not in data and len(data) <= MAX_REQUEST_BYTES:
                    if stop_event.is_set() or time.monotonic() >= deadline:
                        framing_error = "Request timed out."
                        break
                    try:
                        _, chunk = win32file.ReadFile(pipe, 4096)
                        if chunk:
                            data.extend(chunk)
                        else:
                            raise _ClientDisconnected()
                    except pywintypes.error as exc:
                        if exc.winerror == ERROR_NO_DATA:
                            confirm_client_connected(pipe)
                            stop_event.wait(0.025)
                            continue
                        if exc.winerror in (109, 233):
                            raise _ClientDisconnected(exc.winerror) from exc
                        raise
                if len(data) > MAX_REQUEST_BYTES:
                    framing_error = "Request exceeded size limit."
                if b"\n" not in data and framing_error is None:
                    framing_error = "Invalid request framing."

                # Parse only enough of the bounded message to identify the
                # request. This does not execute it. Preserve a syntactically
                # valid UUID so even an unauthorised caller receives a response
                # that can be correlated by its client.
                request = None
                parse_error = None
                if framing_error is None:
                    try:
                        request = json.loads(bytes(data).split(b"\\n", 1)[0].decode("utf-8"))
                        if not isinstance(request, dict):
                            raise ValueError("Request must be a JSON object.")
                        raw_operation = request.get("operation", "unknown")
                        operation = raw_operation[:80] if isinstance(raw_operation, str) else "unknown"
                        raw_request_id = request.get("request_id")
                        if isinstance(raw_request_id, str) and len(raw_request_id) <= 64:
                            try:
                                uuid.UUID(raw_request_id)
                                request_id = raw_request_id
                            except (ValueError, AttributeError):
                                request_id = "unknown"
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
                        parse_error = type(exc).__name__

                # Authenticate only after ReadFile has consumed client data.
                # The pipe DACL is an additional boundary, not a replacement
                # for checking the configured account SID. Parsing above is
                # identification only: dispatch is never called before auth.
                try:
                    caller_sid = _client_sid(pipe)
                except Exception as exc:
                    # Keep the exception text: the type alone is insufficient to
                    # diagnose pywin32 API/version differences. Never log request data.
                    _append_audit({
                        "time_unix": int(time.time()),
                        "status": "AUTHENTICATION_ERROR",
                        "error_type": type(exc).__name__,
                        "error_message": str(exc)[:240],
                    })
                    raise

                if caller_sid != client_sid:
                    _append_audit({
                        "time_unix": int(time.time()),
                        "status": "DENIED",
                        "caller_sid": caller_sid,
                        "operation": operation,
                        "request_id": request_id,
                    })
                    response = {
                        "protocol_version": 1,
                        "request_id": request_id,
                        "status": "REJECTED",
                        "operation": operation,
                        "error": "Unauthorised client.",
                    }
                elif framing_error:
                    response = {
                        "protocol_version": 1,
                        "request_id": request_id,
                        "status": "REJECTED",
                        "operation": operation,
                        "error": framing_error,
                    }
                elif parse_error:
                    response = {
                        "protocol_version": 1,
                        "request_id": request_id,
                        "status": "REJECTED",
                        "operation": operation,
                        "error": parse_error,
                    }
                else:
                    try:
                        response = dispatch(request)
                    except Exception as exc:
                        response = {
                            "protocol_version": 1,
                            "request_id": request_id,
                            "status": "REJECTED",
                            "operation": operation,
                            "error": type(exc).__name__,
                        }

                _append_audit({"time_unix": int(time.time()), "status": response.get("status", "ERROR"), "operation": operation, "request_id": request_id, "caller_sid": caller_sid if 'caller_sid' in locals() else "unknown"})
                output = json.dumps(response, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
                offset = 0
                write_deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS
                while offset < len(output) and time.monotonic() < write_deadline:
                    try:
                        _, written = win32file.WriteFile(pipe, output[offset:])
                        offset += len(output) if written is None else (int(written) if isinstance(written, int) else len(written))
                    except pywintypes.error as exc:
                        if exc.winerror == ERROR_NO_DATA:
                            confirm_client_connected(pipe)
                            stop_event.wait(0.025)
                            continue
                        if exc.winerror in (109, 233):
                            raise _ClientDisconnected(exc.winerror) from exc
                        raise
                if offset < len(output):
                    raise TimeoutError("Timed out while writing the privileged-service response.")

                # Do not disconnect immediately after WriteFile. Windows may
                # still have response bytes queued in the pipe; DisconnectNamedPipe
                # can discard unread data and make the client see ERROR_PIPE_NOT_CONNECTED
                # (233). FlushFileBuffers waits until the client has read the bytes.
                # The client has a bounded read deadline and closes its handle on failure.
                win32file.FlushFileBuffers(pipe)
                _append_audit({
                    "time_unix": int(time.time()),
                    "status": "RESPONSE_CONSUMED",
                    "operation": operation,
                    "request_id": request_id,
                    "caller_sid": caller_sid,
                })
            except Exception as exc:
                # A client may close its handle while connecting, writing, or
                # reading. These Win32 errors describe an expected disconnect,
                # not a service fault. Keep a concise audit record and continue
                # accepting the next client.
                winerror = getattr(exc, "winerror", None)
                if winerror in (109, 232, 233):  # BROKEN_PIPE, NO_DATA, PIPE_NOT_CONNECTED
                    try:
                        _append_audit({
                            "time_unix": int(time.time()),
                            "status": "CLIENT_DISCONNECTED",
                            "error_code": winerror,
                        })
                    except Exception:
                        pass
                else:
                    LOGGER.exception("Named-pipe request failed")
                    try:
                        _append_audit({
                            "time_unix": int(time.time()),
                            "status": "PIPE_REQUEST_ERROR",
                            "error_type": type(exc).__name__,
                            "error_message": str(exc)[:240],
                        })
                    except Exception:
                        pass
                    try:
                        import servicemanager
                        servicemanager.LogErrorMsg(f"NoExiF privileged pipe request failed: {type(exc).__name__}: {str(exc)[:240]}")
                    except Exception:
                        pass
            finally:
                try:
                    win32pipe.DisconnectNamedPipe(pipe)
                except Exception:
                    pass
                win32file.CloseHandle(pipe)
    finally:
        # ConvertStringSecurityDescriptorToSecurityDescriptor returns a
        # pywin32-managed PySECURITY_DESCRIPTOR object. It is not a raw
        # LocalAlloc pointer, and win32security.LocalFree is not a pywin32 API.
        # Releasing the Python reference lets pywin32 manage its lifetime.
        security_attributes.SECURITY_DESCRIPTOR = None
        descriptor = None


if sys.platform == "win32":
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    class NoExiFPrivilegedForensicsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "NoExiFPrivilegedForensics"
        _svc_display_name_ = "NoExiF Privileged Forensics Service"
        _svc_description_ = "Provides narrowly allowlisted, read-only forensic inventory over an ACL-protected named pipe."

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = threading.Event()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.stop_event.set()
            # Wake a blocking ConnectNamedPipe call so the worker can exit.
            try:
                import win32file
                import win32pipe
                handle = win32file.CreateFile(PIPE_NAME, win32file.GENERIC_READ | win32file.GENERIC_WRITE, 0, None, win32file.OPEN_EXISTING, 0, None)
                win32file.CloseHandle(handle)
            except Exception:
                pass

        def SvcDoRun(self):
            servicemanager.LogInfoMsg("NoExiF privileged forensics service starting")
            config = _load_config()
            _append_audit({"time_unix": int(time.time()), "status": "SERVICE_STARTED"})
            _serve_pipe(self.stop_event, config["client_sid"])
            _append_audit({"time_unix": int(time.time()), "status": "SERVICE_STOPPED"})


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("This service can only be installed or run on Windows.")
    import win32serviceutil
    win32serviceutil.HandleCommandLine(NoExiFPrivilegedForensicsService)


if __name__ == "__main__":
    main()
