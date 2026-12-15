"""Evidence validation helpers for NoExiF forensic AI reports.

This module does not decide what happened. It validates the structure and
provenance of inputs/outputs around the language model so that an investigator
can see incomplete answers, duplicate references, and unsupported record IDs.
"""

from __future__ import annotations

import re
from typing import Any

REQUIRED_REPORT_HEADINGS = (
    "executive summary",
    "observed facts",
    "interpretation",
    "alternative explanations / gaps",
    "limitations",
    "recommended next checks",
)

VALID_COVERAGE_STATUSES = {
    "FOUND", "NOT_FOUND", "NOT_REQUESTED", "INCOMPLETE", "COLLECTION_FAILED"
}


def _normalise_reference(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    event_id = item.get("event_id")
    record_id = item.get("event_record_id")
    if event_id is None or record_id is None:
        return None
    return {
        "event_id": str(event_id),
        "event_record_id": str(record_id),
        "time_created": item.get("time_created"),
        "event_xml_sha256": item.get("event_xml_sha256"),
    }


def collect_unique_evidence_references(observations: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Return unique refs keyed by (event_id, record_id), preserving first order."""
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    supplied_count = 0
    for observation in observations:
        if not isinstance(observation, dict):
            continue
        refs = observation.get("evidence") or []
        if not isinstance(refs, list):
            continue
        for raw in refs:
            ref = _normalise_reference(raw)
            if ref is None:
                continue
            supplied_count += 1
            key = (ref["event_id"], ref["event_record_id"])
            if key in seen:
                continue
            seen.add(key)
            unique.append(ref)
    return unique, supplied_count - len(unique)


def validate_coverage(collection: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    """Compare collection and analysis coverage without converting unknowns to absence."""
    collection_rows = collection.get("event_id_status") or []
    analysis_rows = analysis.get("event_coverage") or []

    def as_map(rows: Any) -> dict[str, str]:
        result: dict[str, str] = {}
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict) or row.get("event_id") is None:
                    continue
                result[str(row["event_id"])] = str(row.get("status", "UNKNOWN")).upper()
        return result

    collected = as_map(collection_rows)
    analysed = as_map(analysis_rows)
    mismatches = []
    for event_id in sorted(set(collected) | set(analysed), key=lambda value: (not value.isdigit(), int(value) if value.isdigit() else value)):
        left = collected.get(event_id)
        right = analysed.get(event_id)
        if left != right:
            mismatches.append({"event_id": event_id, "collection_status": left, "analysis_status": right})

    invalid_statuses = [
        {"event_id": event_id, "status": status}
        for event_id, status in collected.items()
        if status not in VALID_COVERAGE_STATUSES
    ]
    return {
        "status": "consistent" if not mismatches and not invalid_statuses else "review_required",
        "mismatches": mismatches,
        "invalid_statuses": invalid_statuses,
        "coverage_source": "collector event_id_status compared with analysis event_coverage",
    }


def extract_record_ids_from_reply(reply: str) -> list[str]:
    """Extract explicit event record IDs mentioned in the model answer."""
    # Record IDs are numeric Windows event record identifiers. Avoid treating
    # event IDs (4663 etc.) as record IDs by requiring nearby record wording or
    # an explicit evidence-style reference pattern.
    patterns = (
        r"(?i)(?:record\s*id|event\s*record\s*id|record\s*#)\s*[:`#]*\s*(\d{4,})",
        r"(?i)(?:event\s+)(\d{6,})\b",
    )
    found: list[str] = []
    for pattern in patterns:
        found.extend(re.findall(pattern, reply or ""))
    return list(dict.fromkeys(found))


def assess_ai_report(
    reply: str,
    finish_reason: str | None,
    unique_references: list[dict[str, Any]],
    coverage_validation: dict[str, Any],
    source_event_count: int,
    collection_returned_events: int | None,
) -> dict[str, Any]:
    """Produce transparent report-quality flags; never silently repair model text."""
    text = reply or ""
    lowered = text.lower()
    missing_headings = [heading for heading in REQUIRED_REPORT_HEADINGS if heading not in lowered]
    allowed_record_ids = {item["event_record_id"] for item in unique_references}
    mentioned_record_ids = extract_record_ids_from_reply(text)
    unverified_record_ids = [item for item in mentioned_record_ids if item not in allowed_record_ids]
    is_truncated = str(finish_reason or "").lower() == "length"
    # Lightweight safeguards for two recurring reasoning errors. These are
    # review flags, not semantic proof that a claim is false.
    causal_absence_pattern = re.search(
        r"(?is)(?:absence|not\s+found|no\s+matching\s+records).{0,180}"
        r"(?:attributable\s+to|caused\s+by|because\s+of|due\s+to)",
        text,
    )
    pnp_sacl_misattribution = any(
        "6416" in sentence and "sacl" in sentence.lower()
        and re.search(r"(?i)because|due to|caused by|explained by|attributable", sentence)
        for sentence in re.split(r"(?<=[.!?])\s+", text)
    )
    count_mismatch = (
        collection_returned_events is not None
        and int(collection_returned_events) != int(source_event_count)
    )

    issues = []
    if is_truncated:
        issues.append("The model stopped because it reached its output token limit; the report may be incomplete.")
    if missing_headings:
        issues.append("The report is missing required section(s): " + ", ".join(missing_headings) + ".")
    if unverified_record_ids:
        issues.append("The model mentioned event record ID(s) not present in the supplied evidence references: " + ", ".join(unverified_record_ids) + ".")
    if causal_absence_pattern:
        issues.append("The report may assign an unsupported cause to an event NOT_FOUND result; investigator review is required.")
    if pnp_sacl_misattribution:
        issues.append("The report may incorrectly attribute Event 6416 to file-system SACL coverage; investigator review is required.")
    if coverage_validation.get("status") != "consistent":
        issues.append("Collection and analysis event-coverage metadata do not match.")
    if count_mismatch:
        issues.append("source_event_count does not match collection.returned_events.")

    status = "review_required" if issues else "checks_passed"
    return {
        "status": status,
        "completion": "incomplete" if is_truncated else "finished",
        "finish_reason": finish_reason,
        "required_sections_present": not missing_headings,
        "missing_sections": missing_headings,
        "unique_evidence_reference_count": len(unique_references),
        "record_ids_mentioned": mentioned_record_ids,
        "unverified_record_ids_mentioned": unverified_record_ids,
        "unsupported_absence_causation_flag": bool(causal_absence_pattern),
        "pnp_sacl_misattribution_flag": pnp_sacl_misattribution,
        "coverage_validation": coverage_validation,
        "source_event_count_matches_collection": not count_mismatch,
        "issues": issues,
        "note": "These checks assess response completeness and reference consistency; they do not validate the truth of the model's interpretations.",
    }
