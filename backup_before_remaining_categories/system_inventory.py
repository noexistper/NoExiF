"""Registered, read-only Windows system inventory tests for NoExiF.

The tests use Python standard-library APIs and fixed, non-user-controlled
PowerShell queries. They never accept or execute arbitrary shell commands.
"""

from __future__ import annotations

from datetime import datetime, timezone
import getpass
import json
import os
import platform
import re
import socket
import subprocess
import sys
from typing import Any, Callable

COLLECTOR_NAME = "NoExiF Windows System Test Library"
COLLECTOR_VERSION = "1.0.1"


TEST_DEFINITIONS: list[dict[str, Any]] = [
    {"test_id": "SYS-001", "name": "Operating system identification", "category": "SYS", "description": "Identify the operating system family and platform.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-002", "name": "Windows version and build", "category": "SYS", "description": "Collect Windows product, release, edition and build metadata.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-003", "name": "Hostname and machine identity", "category": "SYS", "description": "Collect computer name and DNS host identity.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-004", "name": "Hardware and processor information", "category": "SYS", "description": "Collect processor model and logical/physical core information where available.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-005", "name": "RAM and memory configuration", "category": "SYS", "description": "Collect physical memory totals and current availability.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-006", "name": "Physical and logical disk inventory", "category": "SYS", "description": "Inventory physical disks and logical drive letters without reading file contents.", "risk": "read_only", "required_privileges": "standard_user; some disk metadata may require elevation", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-007", "name": "Partition and volume analysis", "category": "SYS", "description": "Collect partition and volume metadata without mounting or modifying volumes.", "risk": "read_only", "required_privileges": "standard_user; some metadata may require elevation", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-008", "name": "Time zone and system clock", "category": "SYS", "description": "Record UTC/local time, timezone and UTC offset at collection.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-009", "name": "Installed Windows updates", "category": "SYS", "description": "List installed Windows hotfix/update records exposed by Get-HotFix.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-010", "name": "Boot configuration and boot history", "category": "SYS", "description": "Collect last boot time and read-only Windows boot-manager configuration metadata.", "risk": "read_only", "required_privileges": "standard_user; boot configuration visibility may vary", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-011", "name": "Environment variable inventory", "category": "SYS", "description": "Inventory environment-variable names while withholding values to avoid exposing secrets.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "SYS-012", "name": "Domain and workgroup membership", "category": "SYS", "description": "Identify domain/workgroup membership and computer domain-join state.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_windows() -> bool:
    return platform.system().lower() == "windows"


def _powershell_json(command: str, timeout: int = 20) -> Any:
    """Run a fixed internal PowerShell query. Callers must not pass user input."""
    if not _is_windows():
        raise OSError("This test requires Windows.")
    completed = subprocess.run(
        [
            "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
            "-Command", command,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        shell=False,
    )
    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout or "PowerShell query failed").strip()
        raise RuntimeError(message[:500])
    output = completed.stdout.strip()
    if not output:
        return None
    return json.loads(output)


def _result(test_id: str, status: str, data: dict[str, Any] | None = None,
            limitations: list[str] | None = None, error: str | None = None) -> dict[str, Any]:
    definition = next(item for item in TEST_DEFINITIONS if item["test_id"] == test_id)
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "test": {
            "test_id": test_id,
            "name": definition["name"],
            "category": definition["category"],
            "collector": COLLECTOR_NAME,
            "collector_version": COLLECTOR_VERSION,
            "risk": definition["risk"],
        },
        "collection": {
            "status": status,
            "collected_at_utc": _now(),
            "host": socket.gethostname(),
            "collector_account": getpass.getuser(),
        },
        "data": data or {},
        "limitations": limitations or [],
    }
    if error:
        payload["collection"]["error"] = error
    return payload


def _unsupported(test_id: str) -> dict[str, Any]:
    return _result(test_id, "unsupported_platform", limitations=["This registered test currently supports Windows only."])


def run_sys_001() -> dict[str, Any]:
    return _result("SYS-001", "completed", {
        "operating_system": platform.system(),
        "platform": platform.platform(),
        "release": platform.release(),
        "machine": platform.machine(),
    }, ["This identifies the running operating-system environment; it is not a forensic acquisition."])


def _windows_major_from_name(value: Any) -> int | None:
    match = re.search(r"\bWindows\s+(10|11)\b", str(value or ""), re.IGNORECASE)
    return int(match.group(1)) if match else None


def run_sys_002() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-002")
    data: dict[str, Any] = {
        "product_name": None, "edition_id": None, "display_version": None,
        "current_build": None, "ubr": None, "platform_version": platform.version(),
        "win32_version": platform.win32_ver(), "os_caption": None,
        "os_version": None, "os_build_number": None,
        "product_name_consistency": "not_comparable",
    }
    status = "completed"
    errors: list[str] = []
    try:
        import winreg
        key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            for field, value_name in [
                ("product_name", "ProductName"), ("edition_id", "EditionID"),
                ("display_version", "DisplayVersion"), ("current_build", "CurrentBuild"),
                ("ubr", "UBR"), ("release_id", "ReleaseId"),
            ]:
                try:
                    data[field] = winreg.QueryValueEx(key, value_name)[0]
                except OSError:
                    pass
    except PermissionError as exc:
        status = "partial"
        errors.append(f"Registry query: {exc}")

    # Corroborate the registry ProductName with the live OS caption/build.
    # Some upgraded Windows installations retain a legacy ProductName value.
    try:
        cim = _powershell_json(
            "$ErrorActionPreference='Stop'; Get-CimInstance Win32_OperatingSystem | "
            "Select-Object Caption,Version,BuildNumber | ConvertTo-Json -Depth 2 -Compress"
        ) or {}
        data["os_caption"] = cim.get("Caption")
        data["os_version"] = cim.get("Version")
        data["os_build_number"] = cim.get("BuildNumber")
        registry_major = _windows_major_from_name(data.get("product_name"))
        caption_major = _windows_major_from_name(data.get("os_caption"))
        if registry_major is not None and caption_major is not None:
            data["product_name_consistency"] = "consistent" if registry_major == caption_major else "mismatch"
        else:
            data["product_name_consistency"] = "not_comparable"
    except Exception as exc:
        status = "partial" if status == "completed" else status
        errors.append(f"OS caption corroboration: {exc}")

    limitations = [
        "Registry ProductName may be stale or inconsistent after a Windows feature upgrade; compare it with the live OS caption and build.",
        "These are live configuration values, not a forensic acquisition or proof of historical OS state.",
    ]
    return _result("SYS-002", status, data, limitations, "; ".join(errors) if errors else None)


def run_sys_003() -> dict[str, Any]:
    return _result("SYS-003", "completed", {
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "computer_name_environment": os.environ.get("COMPUTERNAME"),
        "collector_account": getpass.getuser(),
    }, ["A hostname or FQDN is not proof of a unique physical device identity."])


def run_sys_004() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-004")
    command = (
        "$ErrorActionPreference='Stop'; "
        "Get-CimInstance Win32_Processor | Select-Object Name,Manufacturer,NumberOfCores,"
        "NumberOfLogicalProcessors,MaxClockSpeed,AddressWidth,ProcessorId | ConvertTo-Json -Depth 3 -Compress"
    )
    try:
        processors = _powershell_json(command)
        if isinstance(processors, dict):
            processors = [processors]
        return _result("SYS-004", "completed", {
            "processors": processors or [],
            "logical_cpu_count": os.cpu_count(),
            "architecture": platform.machine(),
        }, ["Processor identifiers and hardware descriptions are host metadata and may be sensitive in shared reports."])
    except Exception as exc:
        return _result("SYS-004", "partial", {
            "processor_description": platform.processor(),
            "logical_cpu_count": os.cpu_count(),
            "architecture": platform.machine(),
        }, ["Detailed processor inventory could not be obtained through CIM."], str(exc))


def run_sys_005() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-005")
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            raise OSError("GlobalMemoryStatusEx failed.")
        return _result("SYS-005", "completed", {
            "physical_memory_total_bytes": int(status.ullTotalPhys),
            "physical_memory_available_bytes": int(status.ullAvailPhys),
            "memory_load_percent": int(status.dwMemoryLoad),
            "page_file_total_bytes": int(status.ullTotalPageFile),
            "page_file_available_bytes": int(status.ullAvailPageFile),
        }, ["Memory availability is a live snapshot and changes continuously."])
    except Exception as exc:
        return _result("SYS-005", "error", {}, ["Memory API query failed; no memory values are asserted."], str(exc))


def run_sys_006() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-006")
    command = (
        "$ErrorActionPreference='Stop'; "
        "$disks=@(Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId,BusType,"
        "PartitionStyle,OperationalStatus,HealthStatus,Size,IsBoot,IsSystem); "
        "$disks | ConvertTo-Json -Depth 3 -Compress"
    )
    try:
        disks = _powershell_json(command)
        if isinstance(disks, dict):
            disks = [disks]
        return _result("SYS-006", "completed", {
            "physical_disks": disks or [],
            "logical_drives": _windows_drive_inventory(),
        }, ["Disk inventory metadata only; no sectors or file contents were acquired.",
            "Disk serial numbers and unique identifiers should be handled as potentially sensitive data."])
    except Exception as exc:
        return _result("SYS-006", "partial", {
            "physical_disks": [],
            "logical_drives": _windows_drive_inventory(),
        }, ["Physical disk metadata query failed; logical drive letters/types may still be available."], str(exc))


def _windows_drive_inventory() -> list[dict[str, Any]]:
    if not _is_windows():
        return []
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_logical_drives = kernel32.GetLogicalDrives
    get_logical_drives.restype = wintypes.DWORD
    get_drive_type = kernel32.GetDriveTypeW
    get_drive_type.argtypes = [wintypes.LPCWSTR]
    get_drive_type.restype = wintypes.UINT
    names = {0: "unknown", 1: "no_root_directory", 2: "removable", 3: "fixed", 4: "remote", 5: "cdrom", 6: "ramdisk"}
    mask = get_logical_drives()
    drives = []
    for index in range(26):
        if mask & (1 << index):
            root = f"{chr(65 + index)}:\\"
            code = int(get_drive_type(root))
            drives.append({"root": root, "drive_type": names.get(code, "unknown"), "drive_type_code": code})
    return drives


def run_sys_007() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-007")
    command = (
        "$ErrorActionPreference='Stop'; "
        "$parts=@(Get-Partition | Select-Object DiskNumber,PartitionNumber,DriveLetter,Type,GptType,"
        "MbrType,Offset,Size,IsBoot,IsSystem,IsHidden); "
        "$vols=@(Get-Volume | Select-Object DriveLetter,FileSystem,FileSystemLabel,DriveType,"
        "HealthStatus,OperationalStatus,Size,SizeRemaining); "
        "[PSCustomObject]@{partitions=$parts;volumes=$vols} | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        data = _powershell_json(command) or {"partitions": [], "volumes": []}
        return _result("SYS-007", "completed", data, [
            "Partition and volume metadata only; no filesystem contents were read.",
            "Hidden or unmounted volumes may not be fully represented by these live management APIs.",
        ])
    except Exception as exc:
        return _result("SYS-007", "error", {}, ["Partition/volume metadata query failed."], str(exc))


def run_sys_008() -> dict[str, Any]:
    now_local = datetime.now().astimezone()
    now_utc = datetime.now(timezone.utc)
    return _result("SYS-008", "completed", {
        "system_time_utc": now_utc.isoformat(),
        "system_time_local": now_local.isoformat(),
        "timezone_name": now_local.tzname(),
        "utc_offset_seconds": int(now_local.utcoffset().total_seconds()) if now_local.utcoffset() else 0,
    }, ["This records the clock as reported by the live host; it does not independently validate clock accuracy or historical drift."])


def run_sys_009() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-009")
    # Get-HotFix may expose InstalledOn as a DateTime, a locale-specific string,
    # an empty value, or an unparseable string. Never sort directly on that
    # provider property: one malformed value must not fail the entire test.
    command = (
        "$ErrorActionPreference='Stop'; "
        "$updates = @(Get-HotFix | ForEach-Object { "
        "$raw = if ($null -ne $_.InstalledOn) { [string]$_.InstalledOn } else { $null }; "
        "$parsed = [datetime]::MinValue; $hasDate = $false; "
        "if ($_.InstalledOn -is [datetime]) { $parsed = $_.InstalledOn; $hasDate = $true } "
        "elseif (-not [string]::IsNullOrWhiteSpace($raw)) { "
        "$candidate = [datetime]::MinValue; "
        "if ([datetime]::TryParse($raw, [Globalization.CultureInfo]::CurrentCulture, "
        "[Globalization.DateTimeStyles]::AssumeLocal, [ref]$candidate)) { $parsed = $candidate; $hasDate = $true } "
        "}; "
        "[PSCustomObject]@{ HotFixID=$_.HotFixID; Description=$_.Description; InstalledBy=$_.InstalledBy; "
        "InstalledOnRaw=$raw; InstalledOnUtc=if ($hasDate) { $parsed.ToUniversalTime().ToString('o') } else { $null }; "
        "InstalledOnParseStatus=if ($hasDate) { 'parsed' } elseif ([string]::IsNullOrWhiteSpace($raw)) { 'unavailable' } else { 'unparseable' }; "
        "SortDate=if ($hasDate) { $parsed } else { [datetime]::MinValue }; Caption=$_.Caption } "
        "} | Sort-Object SortDate -Descending); "
        "$public = @($updates | Select-Object HotFixID,Description,InstalledBy,InstalledOnRaw,InstalledOnUtc,InstalledOnParseStatus,Caption); "
        "$unparsed = @($public | Where-Object { $_.InstalledOnParseStatus -eq 'unparseable' }).Count; "
        "[PSCustomObject]@{ count=$public.Count; unparsed_date_count=$unparsed; installed_updates=$public } | "
        "ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        payload = _powershell_json(command) or {}
        if isinstance(payload, list):
            updates = payload
            unparsed_count = sum(1 for item in updates if item.get("InstalledOnParseStatus") == "unparseable")
        else:
            updates = payload.get("installed_updates") or []
            unparsed_count = int(payload.get("unparsed_date_count") or 0)
        limitations = [
            "Get-HotFix does not enumerate every servicing-stack, Store or application update.",
            "An absent entry is not proof that a security fix is missing; corroborate with Windows Update and servicing records.",
            "Update dates that Windows exposes in an unrecognised format are retained as raw values and excluded from chronological sorting.",
        ]
        return _result("SYS-009", "completed", {
            "update_count": len(updates),
            "unparsed_install_date_count": unparsed_count,
            "installed_updates": updates,
        }, limitations)
    except Exception as exc:
        return _result("SYS-009", "error", {"installed_updates": []}, ["Installed update query failed."], str(exc))


def run_sys_010() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-010")
    command = (
        "$ErrorActionPreference='Continue'; "
        "$os=Get-CimInstance Win32_OperatingSystem | Select-Object LastBootUpTime,LocalDateTime,Caption,Version; "
        "$boot=bcdedit.exe /enum '{bootmgr}' 2>&1; "
        "[PSCustomObject]@{operating_system=$os;boot_manager_output=@($boot)} | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        data = _powershell_json(command)
        return _result("SYS-010", "completed", data or {}, [
            "LastBootUpTime is a live OS-reported value, not a complete historical boot timeline.",
            "BCDEdit output is configuration metadata; this test does not change boot settings.",
        ])
    except Exception as exc:
        return _result("SYS-010", "partial", {}, ["Boot metadata query was incomplete or unavailable."], str(exc))


def run_sys_011() -> dict[str, Any]:
    names = sorted(os.environ.keys(), key=str.casefold)
    sensitive_markers = ("TOKEN", "PASSWORD", "SECRET", "KEY", "CREDENTIAL", "AUTH")
    classified = [
        {"name": name, "value_collected": False,
         "classification": "sensitive_name" if any(marker in name.upper() for marker in sensitive_markers) else "name_only"}
        for name in names
    ]
    return _result("SYS-011", "completed", {
        "variable_count": len(names),
        "variables": classified,
    }, ["Environment-variable values are intentionally not collected to avoid exposing credentials, tokens, API keys or other secrets.",
        "The inventory reflects the collector process environment, which may differ from another user's session."])


def run_sys_012() -> dict[str, Any]:
    if not _is_windows():
        return _unsupported("SYS-012")
    command = (
        "$ErrorActionPreference='Stop'; "
        "Get-CimInstance Win32_ComputerSystem | Select-Object Name,DNSHostName,Domain,PartOfDomain,"
        "Workgroup,DomainRole | ConvertTo-Json -Depth 3 -Compress"
    )
    try:
        data = _powershell_json(command) or {}
        return _result("SYS-012", "completed", {"computer_system": data}, [
            "Domain/workgroup membership is a live configuration snapshot and does not establish which identity authenticated to a particular resource.",
        ])
    except Exception as exc:
        return _result("SYS-012", "partial", {
            "computer_name": os.environ.get("COMPUTERNAME"),
            "user_domain_environment": os.environ.get("USERDOMAIN"),
        }, ["CIM domain/workgroup query failed; environment values are provided only as limited fallback indicators."], str(exc))


# Category ACC is maintained in a separate module to keep the SYS collectors stable.
from backend.app.windows_tests.account_authentication import TEST_DEFINITIONS as ACC_TEST_DEFINITIONS
from backend.app.windows_tests.account_authentication import RUNNERS as ACC_RUNNERS
from backend.app.windows_tests.process_execution import TEST_DEFINITIONS as PROC_TEST_DEFINITIONS
from backend.app.windows_tests.process_execution import RUNNERS as PROC_RUNNERS
from backend.app.windows_tests.filesystem_activity import TEST_DEFINITIONS as FILE_TEST_DEFINITIONS
from backend.app.windows_tests.filesystem_activity import RUNNERS as FILE_RUNNERS
from backend.app.windows_tests.registry_forensics import TEST_DEFINITIONS as REG_TEST_DEFINITIONS
from backend.app.windows_tests.registry_forensics import RUNNERS as REG_RUNNERS
from backend.app.windows_tests.event_log_forensics import TEST_DEFINITIONS as EVT_TEST_DEFINITIONS
from backend.app.windows_tests.event_log_forensics import RUNNERS as EVT_RUNNERS
from backend.app.windows_tests.usb_removable import TEST_DEFINITIONS as USB_TEST_DEFINITIONS
from backend.app.windows_tests.usb_removable import RUNNERS as USB_RUNNERS
from backend.app.windows_tests.extended_categories import TEST_DEFINITIONS as EXTENDED_TEST_DEFINITIONS
from backend.app.windows_tests.extended_categories import RUNNERS as EXTENDED_RUNNERS

TEST_DEFINITIONS.extend(ACC_TEST_DEFINITIONS)
TEST_DEFINITIONS.extend(PROC_TEST_DEFINITIONS)
TEST_DEFINITIONS.extend(FILE_TEST_DEFINITIONS)
TEST_DEFINITIONS.extend(REG_TEST_DEFINITIONS)
TEST_DEFINITIONS.extend(EVT_TEST_DEFINITIONS)
TEST_DEFINITIONS.extend(USB_TEST_DEFINITIONS)
TEST_DEFINITIONS.extend(EXTENDED_TEST_DEFINITIONS)

RUNNERS: dict[str, Callable[[], dict[str, Any]]] = {
    "SYS-001": run_sys_001, "SYS-002": run_sys_002, "SYS-003": run_sys_003,
    "SYS-004": run_sys_004, "SYS-005": run_sys_005, "SYS-006": run_sys_006,
    "SYS-007": run_sys_007, "SYS-008": run_sys_008, "SYS-009": run_sys_009,
    "SYS-010": run_sys_010, "SYS-011": run_sys_011, "SYS-012": run_sys_012,
    **ACC_RUNNERS,
    **PROC_RUNNERS,
    **FILE_RUNNERS,
    **REG_RUNNERS,
    **EVT_RUNNERS,
    **USB_RUNNERS,
    **EXTENDED_RUNNERS,
}


def list_tests() -> list[dict[str, Any]]:
    return [dict(item) for item in TEST_DEFINITIONS]


def get_test_definition(test_id: str) -> dict[str, Any] | None:
    found = next((item for item in TEST_DEFINITIONS if item["test_id"] == test_id.upper()), None)
    return dict(found) if found else None


def run_test(test_id: str) -> dict[str, Any]:
    normalized = test_id.upper()
    runner = RUNNERS.get(normalized)
    if runner is None:
        raise KeyError(normalized)
    try:
        return runner()
    except Exception as exc:
        return _result(normalized, "error", {}, ["Unhandled test execution error; no successful finding should be inferred."], str(exc)[:500])


def run_category(category: str) -> dict[str, Any]:
    normalized = category.upper()
    selected = [item["test_id"] for item in TEST_DEFINITIONS if item["category"] == normalized]
    if not selected:
        raise KeyError(normalized)
    results = [run_test(test_id) for test_id in selected]
    counts = {}
    for result in results:
        status = result["collection"]["status"]
        counts[status] = counts.get(status, 0) + 1
    return {
        "schema_version": "1.0",
        "category": normalized,
        "collector": COLLECTOR_NAME,
        "collector_version": COLLECTOR_VERSION,
        "started_at_utc": results[0]["collection"]["collected_at_utc"] if results else _now(),
        "completed_at_utc": _now(),
        "test_count": len(results),
        "status_counts": counts,
        "results": results,
        "note": "Each test is an independent live read-only snapshot. Results may be partial or unavailable depending on Windows version, permissions and installed management providers.",
    }
