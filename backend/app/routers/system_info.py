"""Read-only host metadata collector for NoExiF.

This module collects basic operating-system metadata only. It does not inspect
user files, read event logs, acquire evidence, or execute shell commands.
"""

from datetime import datetime, timezone
import getpass
import platform
import socket
import sys
from typing import Any

from fastapi import APIRouter

router = APIRouter(prefix="/forensics", tags=["Forensic Collectors"])


def _windows_drive_inventory() -> list[dict[str, Any]]:
    """Return Windows logical drive letters and drive types using read-only APIs."""
    if platform.system() != "Windows":
        return []

    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_logical_drives = kernel32.GetLogicalDrives
    get_logical_drives.restype = wintypes.DWORD
    get_drive_type = kernel32.GetDriveTypeW
    get_drive_type.argtypes = [wintypes.LPCWSTR]
    get_drive_type.restype = wintypes.UINT

    drive_types = {
        0: "unknown",
        1: "no_root_directory",
        2: "removable",
        3: "fixed",
        4: "remote",
        5: "cdrom",
        6: "ramdisk",
    }

    bitmask = get_logical_drives()
    drives: list[dict[str, Any]] = []
    for index in range(26):
        if bitmask & (1 << index):
            root = f"{chr(65 + index)}:\\"
            drive_type_code = int(get_drive_type(root))
            drives.append({
                "root": root,
                "drive_type": drive_types.get(drive_type_code, "unknown"),
                "drive_type_code": drive_type_code,
            })
    return drives


def collect_system_information() -> dict[str, Any]:
    """Collect a small, read-only snapshot of host metadata."""
    is_windows = platform.system() == "Windows"
    windows_version = platform.win32_ver() if is_windows else ("", "", "", "")

    return {
        "collection": {
            "collected_at_utc": datetime.now(timezone.utc).isoformat(),
            "collector": "NoExiF read-only system information collector",
            "collector_version": "0.1.0",
            "status": "completed",
        },
        "host": {
            "hostname": socket.gethostname(),
            "operating_system": platform.system(),
            "os_release": platform.release(),
            "os_version": platform.version(),
            "windows_version": {
                "release": windows_version[0],
                "version": windows_version[1],
                "service_pack": windows_version[2],
                "architecture": windows_version[3],
            } if is_windows else None,
            "machine_architecture": platform.machine(),
            "python_version": sys.version.split()[0],
            "timezone_name": datetime.now().astimezone().tzname(),
            "collector_process_account": getpass.getuser(),
        },
        "storage": {
            "logical_drives": _windows_drive_inventory(),
            "inventory_note": "Drive letters and drive types only; no file contents or volume data were read.",
        },
        "limitations": [
            "This is a live system metadata snapshot, not a forensic image or evidence acquisition.",
            "The collector process account may differ from the interactive user currently signed in to Windows.",
            "Drive type does not establish the identity of a USB device or prove that files were transferred.",
            "No event logs, registry hives, user files, browser data, or file-system contents were examined.",
            "The response has not been independently validated or cryptographically signed.",
        ],
    }


@router.get("/system-information")
async def get_system_information():
    """Return a read-only system information snapshot from the backend host."""
    return collect_system_information()
