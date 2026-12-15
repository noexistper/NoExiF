"""Read-only Windows Security Event Log collector for NoExiF v0.3.0.

Supports comma-separated and repeated event_ids query parameters. A completed
query distinguishes FOUND, NOT_FOUND and NOT_REQUESTED for every supported ID.
A failed query returns an explicit COLLECTION_FAILED HTTP error; it is never
silently represented as an empty result set.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import platform
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from fastapi import APIRouter, HTTPException, Query

router = APIRouter(prefix="/forensics", tags=["Forensic Collectors"])

SUPPORTED_EVENT_IDS = {4660,  4663, 4664, 6416}
MAX_EVENT_IDS = 10
MAX_EVENTS_LIMIT = 500
COMMAND_TIMEOUT_SECONDS = 45
AUDIT_POLICY_SUBCATEGORIES = ("File System", "Plug and Play Events", "Removable Storage")

ACCESS_RESOURCE_LABELS = {
    "%%4416": "ReadData (or ListDirectory)",
    "%%4417": "WriteData (or AddFile)",
    "%%4418": "AppendData (or AddSubdirectory or CreatePipeInstance)",
    "%%4419": "ReadEA",
    "%%4420": "WriteEA",
    "%%4421": "Execute/Traverse",
    "%%4422": "DeleteChild",
    "%%4423": "ReadAttributes",
    "%%4424": "WriteAttributes",
    "%%1537": "DELETE",
    "%%1538": "READ_CONTROL",
    "%%1539": "WRITE_DAC",
    "%%1540": "WRITE_OWNER",
    "%%1541": "SYNCHRONIZE",
}


def _normalise_event_ids(values: list[str] | list[int] | None) -> list[int]:
    """Accept event_ids=4660,4663 and repeated event_ids=4660&event_ids=4663."""
    if not values:
        raise HTTPException(status_code=422, detail="Provide at least one event ID.")

    parsed: list[int] = []
    for value in values:
        for token in str(value).split(","):
            token = token.strip()
            if not token:
                continue
            if not token.isdigit():
                raise HTTPException(
                    status_code=422,
                    detail=f"Invalid event ID '{token}'. Provide numeric IDs separated by commas or repeated parameters.",
                )
            event_id = int(token)
            if event_id not in parsed:
                parsed.append(event_id)

    if not parsed:
        raise HTTPException(status_code=422, detail="Provide at least one valid event ID.")
    if len(parsed) > MAX_EVENT_IDS:
        raise HTTPException(status_code=422, detail=f"Provide no more than {MAX_EVENT_IDS} distinct event IDs.")
    unsupported = [event_id for event_id in parsed if event_id not in SUPPORTED_EVENT_IDS]
    if unsupported:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported event ID(s): {unsupported}. Supported IDs are: {sorted(SUPPORTED_EVENT_IDS)}",
        )
    return parsed


def _event_id_status(requested_ids: list[int], events: list[dict[str, Any]], truncated: bool) -> list[dict[str, Any]]:
    counts = Counter(event.get("event_id") for event in events)
    result = []
    for event_id in sorted(SUPPORTED_EVENT_IDS):
        if event_id not in requested_ids:
            status = "NOT_REQUESTED"
        elif counts.get(event_id, 0):
            status = "FOUND"
        elif truncated:
            status = "INCOMPLETE"
        else:
            status = "NOT_FOUND"
        result.append({
            "event_id": event_id,
            "status": status,
            "returned_events": counts.get(event_id, 0),
            "query_truncated": truncated if event_id in requested_ids else False,
        })
    return result


def _collection_failed(status_code: int, message: str, requested_ids: list[int]) -> None:
    statuses = [
        {
            "event_id": event_id,
            "status": "COLLECTION_FAILED" if event_id in requested_ids else "NOT_REQUESTED",
            "returned_events": 0,
        }
        for event_id in sorted(SUPPORTED_EVENT_IDS)
    ]
    raise HTTPException(
        status_code=status_code,
        detail={
            "status": "COLLECTION_FAILED",
            "message": message,
            "event_id_status": statuses,
        },
    )


def _utc_iso(value: datetime | None, field_name: str) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} must include a timezone, for example 2026-12-10T09:00:00Z",
        )
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(parent: ET.Element, wanted: str) -> str | None:
    for child in parent.iter():
        if _local_name(child.tag) == wanted and child is not parent:
            return child.text
    return None


def _event_data_map(event_data: list[dict[str, str | None]]) -> dict[str, str]:
    return {
        str(item["name"]): str(item["value"])
        for item in event_data
        if item.get("name") is not None and item.get("value") is not None
    }


def _decode_access_list(raw_value: str | None) -> list[dict[str, str]]:
    if not raw_value:
        return []
    return [
        {
            "code": token,
            "description": ACCESS_RESOURCE_LABELS.get(token, "Unresolved Windows resource identifier"),
        }
        for token in raw_value.split()
    ]


def _parse_event(event: ET.Element) -> dict[str, Any]:
    system = next((child for child in event if _local_name(child.tag) == "System"), None)
    if system is None:
        system = ET.Element("System")

    event_id_text = _child_text(system, "EventID")
    provider_node = next((node for node in system.iter() if _local_name(node.tag) == "Provider"), None)
    time_node = next((node for node in system.iter() if _local_name(node.tag) == "TimeCreated"), None)
    execution_node = next((node for node in system.iter() if _local_name(node.tag) == "Execution"), None)
    security_node = next((node for node in system.iter() if _local_name(node.tag) == "Security"), None)

    event_data: list[dict[str, str | None]] = []
    for node in event.iter():
        if _local_name(node.tag) == "Data":
            event_data.append({"name": node.attrib.get("Name"), "value": node.text})

    data = _event_data_map(event_data)
    raw_access_list = data.get("AccessList")
    raw_access_mask = data.get("AccessMask")
    actor_pid = data.get("ProcessId")
    try:
        actor_pid_decimal = int(actor_pid, 0) if actor_pid else None
    except ValueError:
        actor_pid_decimal = None
    try:
        access_mask_decimal = int(raw_access_mask, 0) if raw_access_mask else None
    except ValueError:
        access_mask_decimal = None

    event_xml = ET.tostring(event, encoding="unicode")
    return {
        "event_id": int(event_id_text) if event_id_text and event_id_text.isdigit() else None,
        "provider": provider_node.attrib.get("Name") if provider_node is not None else None,
        "time_created": time_node.attrib.get("SystemTime") if time_node is not None else None,
        "event_record_id": _child_text(system, "EventRecordID"),
        "channel": _child_text(system, "Channel"),
        "computer": _child_text(system, "Computer"),
        "user_id": security_node.attrib.get("UserID") if security_node is not None else None,
        "process_id": execution_node.attrib.get("ProcessID") if execution_node is not None else None,
        "system_execution_process_id": execution_node.attrib.get("ProcessID") if execution_node is not None else None,
        "thread_id": execution_node.attrib.get("ThreadID") if execution_node is not None else None,
        "subject": {
            "sid": data.get("SubjectUserSid"),
            "account_name": data.get("SubjectUserName"),
            "domain": data.get("SubjectDomainName"),
            "logon_id": data.get("SubjectLogonId"),
        },
        "object": {
            "server": data.get("ObjectServer"),
            "type": data.get("ObjectType"),
            "name": data.get("ObjectName"),
            "handle_id": data.get("HandleId"),
        },
        "access": {
            "raw_list": raw_access_list,
            "decoded": _decode_access_list(raw_access_list),
            "mask": raw_access_mask,
            "mask_decimal": access_mask_decimal,
        },
        "actor_process": {
            "process_id": actor_pid,
            "process_id_decimal": actor_pid_decimal,
            "process_name": data.get("ProcessName"),
        },
        "event_data": event_data,
        "event_xml": event_xml,
        "event_xml_sha256": hashlib.sha256(event_xml.encode("utf-8")).hexdigest(),
        "hash_scope": "SHA-256 of the XML serialization returned by the Windows event query; not a signature of the original EVTX file.",
    }


def _build_xpath(event_ids: list[int], start_time: str | None, end_time: str | None) -> str:
    event_filter = " or ".join(f"EventID={event_id}" for event_id in event_ids)
    system_terms = [f"({event_filter})"]
    if start_time:
        system_terms.append(f"TimeCreated[@SystemTime >= '{start_time}']")
    if end_time:
        system_terms.append(f"TimeCreated[@SystemTime <= '{end_time}']")
    return "*[System[" + " and ".join(system_terms) + "]]"


def _audit_policy_snapshot() -> dict[str, Any]:
    """Best-effort current audit-policy snapshot; it is not historical proof."""
    executable = shutil.which("auditpol.exe") or shutil.which("auditpol")
    captured_at = datetime.now(timezone.utc).isoformat()
    if not executable:
        return {
            "status": "unavailable",
            "captured_at_utc": captured_at,
            "message": "auditpol utility was not found; audit policy was not assessed.",
            "subcategories": [],
        }

    results = []
    for subcategory in AUDIT_POLICY_SUBCATEGORIES:
        try:
            completed = subprocess.run(
                [executable, "/get", f'/subcategory:{subcategory}', "/r"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
                shell=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            results.append({
                "subcategory": subcategory,
                "status": "captured" if completed.returncode == 0 else "unavailable",
                "return_code": completed.returncode,
                "output": (completed.stdout or completed.stderr).strip()[:3000],
            })
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append({"subcategory": subcategory, "status": "unavailable", "message": str(exc)[:500]})

    captured_count = sum(item["status"] == "captured" for item in results)
    return {
        "status": "captured" if captured_count == len(results) else ("partial" if captured_count else "unavailable"),
        "captured_at_utc": captured_at,
        "scope": "Current policy snapshot only; it does not prove which policy was active when historical events occurred.",
        "subcategories": results,
    }


@router.get("/windows-event-logs")
async def collect_windows_security_events(
    event_ids: list[str] = Query(default=["4660", "4663", "4664", "6416"]),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    max_events: int = Query(default=100, ge=1, le=MAX_EVENTS_LIMIT),
) -> dict[str, Any]:
    """Read selected Windows Security events without changing the event log."""
    requested_ids = _normalise_event_ids(event_ids)
    if platform.system() != "Windows":
        raise HTTPException(status_code=501, detail="This collector must run on Windows.")

    start_utc = _utc_iso(start_time, "start_time")
    end_utc = _utc_iso(end_time, "end_time")
    if start_utc and end_utc and start_utc > end_utc:
        raise HTTPException(status_code=422, detail="start_time must be earlier than or equal to end_time.")

    executable = shutil.which("wevtutil.exe") or shutil.which("wevtutil")
    if not executable:
        _collection_failed(500, "Windows wevtutil utility was not found.", requested_ids)

    xpath = _build_xpath(requested_ids, start_utc, end_utc)
    command = [executable, "qe", "Security", f"/q:{xpath}", "/f:RenderedXml", "/rd:true", f"/c:{max_events}"]
    collected_at = datetime.now(timezone.utc).isoformat()

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        _collection_failed(504, "Windows event query exceeded the 45-second timeout.", requested_ids)
    except OSError as exc:
        _collection_failed(500, f"Could not start Windows event query: {exc}", requested_ids)

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "Windows event query failed").strip()
        lowered = detail.lower()
        if "access is denied" in lowered or "access denied" in lowered or "error 5" in lowered:
            _collection_failed(403, "Access to the Security log was denied. Run the backend with an account that has permission to read this log.", requested_ids)
        _collection_failed(500, f"Windows event query failed: {detail[:1500]}", requested_ids)

    events: list[dict[str, Any]] = []
    raw_output = completed.stdout.strip()
    if raw_output:
        try:
            root = ET.fromstring("<Events>" + raw_output + "</Events>")
            events = [_parse_event(node) for node in root if _local_name(node.tag) == "Event"]
        except (ET.ParseError, ValueError) as exc:
            _collection_failed(502, f"Windows returned event data that could not be parsed: {exc}", requested_ids)

    truncated_at_limit = len(events) >= max_events
    event_status = _event_id_status(requested_ids, events, truncated_at_limit)
    audit_policy = _audit_policy_snapshot()
    return {
        "collection": {
            "collector": "NoExiF read-only Windows Security Event Log collector",
            "collector_version": "0.3.0",
            "collected_at_utc": collected_at,
            "status": "completed",
            "host": platform.node(),
            "log_name": "Security",
            "requested_event_ids": requested_ids,
            "event_id_status": event_status,
            "start_time_utc": start_utc,
            "end_time_utc": end_utc,
            "max_events": max_events,
            "returned_events": len(events),
            "truncated_at_limit": truncated_at_limit,
            "audit_policy_snapshot": audit_policy,
            "sacl_coverage": {
                "status": "not_assessed",
                "message": "SACL coverage is object-specific. This collector does not enumerate or verify SACLs for every object represented in the event log.",
            },
            "limitations": [
                "This is a live query of the current Windows Security event log, not a forensic acquisition of the original EVTX file.",
                "A NOT_FOUND event status means only that the completed, non-truncated query returned no matching record within its filters and retained log contents.",
                "INCOMPLETE means the query reached its result limit before a no-match result could be established for that event ID.",
                "A COLLECTION_FAILED status means the query did not complete; no absence conclusion may be drawn for that event ID.",
                "The audit-policy snapshot reflects current settings only and does not establish historical settings at the event time.",
                "SACL coverage is not assessed by this collector and must be checked for the specific target objects and relevant audit rights.",
            ],
        },
        "events": events,
        "limitations": [
            "This is a live query of the current Windows Security event log, not a forensic acquisition of the original EVTX file.",
            "A NOT_FOUND event status means only that the completed, non-truncated query returned no matching record within its filters and retained log contents.",
            "INCOMPLETE means the query reached its result limit before a no-match result could be established for that event ID.",
            "A COLLECTION_FAILED status means the query did not complete; no absence conclusion may be drawn for that event ID.",
            "The audit-policy snapshot reflects current settings only and does not establish historical settings at the event time.",
            "SACL coverage is not assessed by this collector and must be checked for the specific target objects and relevant audit rights.",
            "Events depend on audit policy, object SACLs, retention, permissions, filters and collection timing.",
            "A matching event does not by itself prove successful file transfer to a USB device or identify the human physically operating the computer.",
            "The event XML hash covers the returned XML serialization, not the original EVTX file or the authenticity of the event.",
            "Unknown AccessList resource identifiers are preserved as raw codes and are not interpreted.",
            "The endpoint has no authentication or company-tenant isolation yet; keep the backend bound to localhost and do not expose it to a network.",
        ],
    }
