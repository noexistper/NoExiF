"""Evidence-grounded interpretation of selected Windows Security events v0.3.0.

Consumes NoExiF's read-only collector output and explicitly distinguishes
searched/no-result event IDs from event IDs that were not requested or whose
collection failed. It does not execute commands or modify event logs.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Query

from backend.app.routers.windows_event_logs import collect_windows_security_events

router = APIRouter(prefix="/forensics", tags=["Forensic Analysis"])


def _event_data(event: dict[str, Any]) -> dict[str, str]:
    return {
        str(item.get("name")): str(item.get("value"))
        for item in event.get("event_data", [])
        if item.get("name") is not None and item.get("value") is not None
    }


def _access_descriptions(event: dict[str, Any]) -> list[str]:
    access = event.get("access", {})
    decoded = access.get("decoded", []) if isinstance(access, dict) else []
    return [str(item.get("description")) for item in decoded if item.get("description")]


def _evidence_ref(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": event.get("event_id"),
        "event_record_id": event.get("event_record_id"),
        "time_created": event.get("time_created"),
        "event_xml_sha256": event.get("event_xml_sha256"),
    }


def _coverage_map(collection: dict[str, Any] | None) -> dict[int, dict[str, Any]]:
    if not isinstance(collection, dict):
        return {}
    result = {}
    for item in collection.get("event_id_status", []):
        if isinstance(item, dict) and item.get("event_id") is not None:
            try:
                result[int(item["event_id"])] = item
            except (TypeError, ValueError):
                continue
    return result


def interpret_windows_events(
    events: list[dict[str, Any]],
    collection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create cautious observations and an explicit event-query coverage assessment."""
    observations: list[dict[str, Any]] = []
    warnings: list[str] = []
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    coverage = _coverage_map(collection)

    for event in events:
        event_id = event.get("event_id")
        data = _event_data(event)
        subject = event.get("subject") or {}
        actor = event.get("actor_process") or {}
        obj = event.get("object") or {}
        account = subject.get("account_name") or data.get("SubjectUserName") or "Unknown account"
        domain = subject.get("domain") or data.get("SubjectDomainName")
        object_name = obj.get("name") or data.get("ObjectName")
        process_name = actor.get("process_name") or data.get("ProcessName")
        logon_id = subject.get("logon_id") or data.get("SubjectLogonId") or ""
        actor_pid = actor.get("process_id") or data.get("ProcessId") or ""
        handle_id = obj.get("handle_id") or data.get("HandleId") or ""
        access_descriptions = _access_descriptions(event)
        evidence = _evidence_ref(event)

        if event_id == 4663:
            if object_name:
                grouped[(str(account), str(logon_id), str(object_name))].append(event)
            observations.append({
                "type": "object_access",
                "severity": "informational",
                "statement": f"Windows recorded access to {object_name or 'an object'} by {account}.",
                "observed_facts": {
                    "account": account,
                    "domain": domain,
                    "object": object_name,
                    "object_type": obj.get("type") or data.get("ObjectType"),
                    "process_name": process_name,
                    "process_id": actor_pid,
                    "handle_id": handle_id,
                    "accesses": access_descriptions,
                    "access_mask": (event.get("access") or {}).get("mask"),
                },
                "interpretation": (
                    "Event 4663 records that an audited access right was used on the object. "
                    "It does not by itself establish that the object was copied, exfiltrated, "
                    "or transferred to removable media."
                ),
                "evidence": [evidence],
            })

        elif event_id == 4660:
            observations.append({
                "type": "object_deletion",
                "severity": "notable",
                "statement": f"Windows recorded deletion activity by {account}.",
                "observed_facts": {
                    "account": account,
                    "domain": domain,
                    "handle_id": handle_id,
                    "process_name": process_name,
                    "process_id": actor_pid,
                    "logon_id": logon_id,
                },
                "interpretation": (
                    "Event 4660 indicates that an object was deleted, but does not include "
                    "the object name. Correlation with related events, including matching "
                    "handle and logon context, may help identify it."
                ),
                "evidence": [evidence],
            })

        elif event_id == 4664:
            observations.append({
                "type": "hard_link_created",
                "severity": "notable",
                "statement": f"Windows recorded a hard-link creation event for {account}.",
                "observed_facts": {
                    "account": account,
                    "domain": domain,
                    "event_data": data,
                    "process_name": process_name,
                    "process_id": actor_pid,
                },
                "interpretation": (
                    "Event 4664 concerns creation of a hard link. It is not, by itself, "
                    "evidence of a folder creation or a generic USB file copy."
                ),
                "evidence": [evidence],
            })

        elif event_id == 6416:
            observations.append({
                "type": "external_device_recognised",
                "severity": "notable",
                "statement": "Windows recorded recognition of a new external device.",
                "observed_facts": {"account": account, "domain": domain, "event_data": data},
                "interpretation": (
                    "Event 6416 can indicate that Windows recognised a new external device. "
                    "It does not prove that files were copied to or from it, or identify "
                    "the person physically handling it."
                ),
                "evidence": [evidence],
            })

    for (account, logon_id, object_name), related in grouped.items():
        access_sets = [set(_access_descriptions(event)) for event in related]
        combined = sorted(set().union(*access_sets)) if access_sets else []
        if len(related) > 1:
            observations.append({
                "type": "correlated_object_access",
                "severity": "informational",
                "statement": (
                    f"{len(related)} audited access event(s) concern the same object "
                    f"and account context: {object_name}."
                ),
                "observed_facts": {
                    "account": account,
                    "logon_id": logon_id,
                    "object": object_name,
                    "recorded_access_types": combined,
                    "event_count": len(related),
                },
                "interpretation": (
                    "These records share the account, logon ID, and object path. This supports "
                    "grouping them as related access observations; it does not establish "
                    "the user's intent or a transfer destination."
                ),
                "evidence": [_evidence_ref(event) for event in related],
            })

    # Coverage is explicit for all supported IDs. NOT_REQUESTED is never treated as NOT_FOUND.
    if collection is not None:
        for event_id in sorted((4660, 4663, 4664, 6416)):
            item = coverage.get(event_id, {"event_id": event_id, "status": "NOT_REQUESTED", "returned_events": 0})
            status = item.get("status", "UNKNOWN")
            count = item.get("returned_events", 0)
            if status == "NOT_FOUND":
                warnings.append(
                    f"Event {event_id} was requested and the completed query returned no matching records. "
                    "This does not prove the activity did not occur; audit policy, SACLs, retention, "
                    "filters, permissions and collection timing can affect availability."
                )
            elif status == "NOT_REQUESTED":
                warnings.append(
                    f"Event {event_id} was NOT_REQUESTED. No conclusion can be drawn about whether "
                    "that event exists in the Security log."
                )
            elif status == "INCOMPLETE":
                warnings.append(
                    f"Event {event_id} had no matching record in the returned subset, but the query reached its result limit. "
                    "Its absence cannot be established until the query is repeated with a higher limit or narrower time window."
                )
            elif status == "COLLECTION_FAILED":
                warnings.append(
                    f"Collection of Event {event_id} FAILED. Its presence or absence cannot be assessed."
                )
        if collection.get("truncated_at_limit"):
            warnings.append(
                "The query reached its configured event limit. The returned set may be incomplete; "
                "increase the limit or narrow the time window before drawing coverage conclusions."
            )
    elif not events:
        warnings.append(
            "No matching events were supplied. Without collection metadata, it is unknown which "
            "event IDs were requested or whether collection completed."
        )

    audit_snapshot = (collection or {}).get("audit_policy_snapshot", {})
    if audit_snapshot:
        if audit_snapshot.get("status") in {"unavailable", "partial"}:
            warnings.append("The current audit-policy snapshot is unavailable or partial; policy coverage is not fully assessed.")
        warnings.append(
            "The audit-policy snapshot is current-state information only; it does not prove the policy active at the time of historical events."
        )
    sacl = (collection or {}).get("sacl_coverage", {})
    if sacl.get("status") == "not_assessed":
        warnings.append("Object-specific SACL coverage was not assessed by this collection.")

    return {
        "analysis": {
            "engine": "NoExiF rule-based Windows event interpreter",
            "engine_version": "0.2.0",
            "analysed_at_utc": datetime.now(timezone.utc).isoformat(),
            "method": "Deterministic interpretation of collected event fields and explicit query-coverage metadata; no generative AI inference.",
            "events_analysed": len(events),
            "observations_count": len(observations),
        },
        "event_coverage": [
            coverage.get(event_id, {"event_id": event_id, "status": "NOT_REQUESTED", "returned_events": 0})
            for event_id in sorted((4660, 4663, 4664, 6416))
        ],
        "observations": observations,
        "warnings": warnings,
        "overall_assessment": (
            "The analysis reports only what the supplied Windows event records and collection metadata support. "
            "NOT_FOUND means no matching record was returned by a completed query; NOT_REQUESTED means the "
            "event ID was not queried. Neither status proves that an activity did not occur. The analysis "
            "does not independently establish user intent, successful file transfer, or physical identity."
        ),
        "limitations": [
            "This is an interpretation of a live event-log query, not a forensic image or complete EVTX acquisition.",
            "NOT_FOUND is limited to a completed, non-truncated query, selected filters, retained log contents and collection time.",
            "INCOMPLETE means the query limit prevented a reliable no-match conclusion for that event ID.",
            "NOT_REQUESTED means the event ID was not searched; no absence conclusion is valid for it.",
            "COLLECTION_FAILED means no reliable presence/absence assessment can be made for the affected event ID.",
            "Current audit-policy settings do not prove historical settings at the time of an event.",
            "Object-specific SACL coverage is not verified by this collector.",
            "Event 4663 records audited access, not necessarily copying or exfiltration.",
            "Event 6416 device recognition does not prove file transfer.",
            "Correlations are based on available event fields and should be reviewed by an investigator.",
            "This rule-based module does not use the local language model and does not replace expert examination.",
        ],
    }


@router.get("/windows-event-analysis")
async def analyse_windows_security_events(
    event_ids: list[str] = Query(default=["4660", "4663", "4664", "6416"]),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    max_events: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    """Collect and interpret selected Windows Security events in one request."""
    result = await collect_windows_security_events(
        event_ids=event_ids,
        start_time=start_time,
        end_time=end_time,
        max_events=max_events,
    )
    collection = result.get("collection", {})
    events = result.get("events", [])
    analysis = interpret_windows_events(events, collection=collection)
    return {
        "collection": collection,
        "analysis": analysis,
        "source_event_count": len(events),
    }
