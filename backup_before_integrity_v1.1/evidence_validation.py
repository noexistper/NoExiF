"""Read-only evidence and audit integrity validation for NoExiF."""

import hashlib
import hmac
import json
import re
from datetime import datetime
from pathlib import Path


_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_EVIDENCE_ID_RE = re.compile(r"^EVD-[A-F0-9]{12}$")
_REQUIRED_PROVENANCE = (
    "evidence_id",
    "filename",
    "description",
    "acquisition_source",
    "acquisition_method",
    "stored_path",
    "sha256",
    "file_size_bytes",
    "acquired_at",
    "investigator",
    "status",
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(parent.resolve(strict=True))
        return True
    except (ValueError, OSError):
        return False


def _validate_audit_chain(audit_file: Path) -> dict:
    """Validate JSONL structure, each event hash, and previous-event links."""
    if not audit_file.is_file():
        return {
            "status": "MISSING",
            "event_count": 0,
            "valid_event_count": 0,
            "issues": [{"code": "AUDIT_FILE_MISSING", "line": None}],
        }

    issues = []
    valid_count = 0
    event_count = 0
    previous_hash = None

    try:
        with audit_file.open("r", encoding="utf-8") as stream:
            for line_number, raw_line in enumerate(stream, 1):
                if not raw_line.strip():
                    issues.append({"code": "BLANK_LINE", "line": line_number})
                    continue

                event_count += 1
                try:
                    event = json.loads(raw_line)
                except json.JSONDecodeError:
                    issues.append({"code": "INVALID_JSON", "line": line_number})
                    # Cannot safely establish the next link after a malformed row.
                    previous_hash = None
                    continue

                if not isinstance(event, dict):
                    issues.append({"code": "EVENT_NOT_OBJECT", "line": line_number})
                    previous_hash = None
                    continue

                supplied_hash = event.get("event_hash")
                if not isinstance(supplied_hash, str) or not _SHA256_RE.fullmatch(supplied_hash):
                    issues.append({"code": "INVALID_EVENT_HASH_FORMAT", "line": line_number})
                    calculated_hash = None
                else:
                    body = {key: value for key, value in event.items() if key != "event_hash"}
                    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
                    calculated_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                    if not hmac.compare_digest(supplied_hash.lower(), calculated_hash):
                        issues.append({"code": "EVENT_HASH_MISMATCH", "line": line_number})

                expected_previous = event.get("previous_event_hash")
                if expected_previous != previous_hash:
                    issues.append({
                        "code": "PREVIOUS_HASH_MISMATCH",
                        "line": line_number,
                        "expected": previous_hash,
                        "actual": expected_previous,
                    })

                timestamp = event.get("timestamp")
                try:
                    if not isinstance(timestamp, str):
                        raise ValueError("timestamp is not a string")
                    datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                except ValueError:
                    issues.append({"code": "INVALID_TIMESTAMP", "line": line_number})

                if calculated_hash and supplied_hash and calculated_hash == supplied_hash.lower():
                    valid_count += 1
                # Continue the chain from the stored hash so later links can still
                # be diagnosed, even when this event's own contents were altered.
                previous_hash = supplied_hash if isinstance(supplied_hash, str) else None

    except OSError as error:
        return {
            "status": "COLLECTION_ERROR",
            "event_count": event_count,
            "valid_event_count": valid_count,
            "issues": [{"code": "AUDIT_READ_ERROR", "message": str(error)}],
        }

    return {
        "status": "VALID" if not issues else "INVALID",
        "event_count": event_count,
        "valid_event_count": valid_count,
        "issues": issues,
        "limitations": [
            "A valid hash chain detects inconsistencies relative to the stored chain; it does not prevent an attacker with write access from rewriting the entire file.",
            "The audit log is not externally signed or anchored in a separate trusted system.",
        ],
    }


def _canonical_sha256(value) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def seal_case_evidence_registry(case_dir: Path, investigator: str = "Unassigned") -> dict:
    """Create an audited baseline commitment for existing registry records.

    This is an explicit administrative action. It records the registry state
    as observed now; it does not retroactively prove the original acquisition.
    """
    from backend.app.case_manager import record_audit_event

    case_dir = Path(case_dir).resolve()
    evidence_dir = case_dir / "Evidence"
    registry_file = evidence_dir / "evidence_registry.json"
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    if not (case_dir / "Case_Information" / "case.json").is_file() or not audit_file.is_file():
        raise ValueError("Invalid case directory.")
    if not registry_file.is_file():
        raise ValueError("Evidence registry does not exist.")
    try:
        records = json.loads(registry_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("Evidence registry cannot be read.") from error
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise ValueError("Evidence registry must be a list of JSON objects before it can be sealed.")

    chain = _validate_audit_chain(audit_file)
    if chain.get("status") != "VALID":
        raise ValueError("Audit chain must validate before the evidence registry can be sealed.")

    record_commitments = []
    for row in records:
        record_hash = _canonical_sha256(row)
        record_audit_event(
            case_dir=case_dir,
            action="EVIDENCE_REGISTRY_RECORD_SEALED",
            actor=investigator,
            details={
                "evidence_id": row.get("evidence_id"),
                "record_sha256": record_hash,
                "baseline_type": "EXPLICIT_REVIEW_BASELINE",
                "commitment_version": "1.1.0",
            },
        )
        record_commitments.append({"evidence_id": row.get("evidence_id"), "record_sha256": record_hash})

    snapshot_hash = _canonical_sha256(records)
    seal_event = record_audit_event(
        case_dir=case_dir,
        action="EVIDENCE_REGISTRY_SEALED",
        actor=investigator,
        details={
            "registry_sha256": snapshot_hash,
            "record_count": len(records),
            "baseline_type": "EXPLICIT_REVIEW_BASELINE",
            "commitment_version": "1.1.0",
        },
    )
    return {
        "status": "SEALED",
        "record_count": len(records),
        "registry_sha256": snapshot_hash,
        "record_commitments": record_commitments,
        "audit_event_id": seal_event["event_id"],
        "sealed_at": seal_event["timestamp"],
        "investigator": investigator,
        "important_note": "This seals the registry as observed now; it does not retroactively prove original acquisition authenticity or correctness.",
    }


def validate_case_evidence(case_dir: Path) -> dict:
    """Read-only validation of evidence registry, stored files, provenance and audit chain."""
    case_dir = Path(case_dir).resolve()
    evidence_dir = case_dir / "Evidence"
    registry_file = evidence_dir / "evidence_registry.json"
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    findings = []

    if not (case_dir / "Case_Information" / "case.json").is_file():
        raise ValueError("Invalid case directory: case information is missing.")
    if not evidence_dir.is_dir():
        findings.append({
            "severity": "critical",
            "code": "EVIDENCE_DIRECTORY_MISSING",
            "message": "The case Evidence directory is missing.",
        })
        registry = []
    elif not registry_file.is_file():
        findings.append({
            "severity": "high",
            "code": "EVIDENCE_REGISTRY_MISSING",
            "message": "The evidence registry file is missing.",
        })
        registry = []
    else:
        try:
            registry = json.loads(registry_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            findings.append({
                "severity": "critical",
                "code": "EVIDENCE_REGISTRY_UNREADABLE",
                "message": "The evidence registry cannot be parsed.",
            })
            registry = None

    if registry is None:
        records = []
    elif not isinstance(registry, list):
        findings.append({
            "severity": "critical",
            "code": "EVIDENCE_REGISTRY_NOT_LIST",
            "message": "The evidence registry root must be a JSON list.",
        })
        records = []
    else:
        records = registry

    seen_ids = set()
    evidence_results = []

    for index, record in enumerate(records):
        if not isinstance(record, dict):
            findings.append({
                "severity": "critical",
                "code": "EVIDENCE_RECORD_NOT_OBJECT",
                "record_index": index,
                "message": "Evidence registry entry is not a JSON object.",
            })
            continue

        evidence_id = record.get("evidence_id")
        record_findings = []
        if not isinstance(evidence_id, str) or not _EVIDENCE_ID_RE.fullmatch(evidence_id):
            record_findings.append("INVALID_EVIDENCE_ID")
        elif evidence_id in seen_ids:
            record_findings.append("DUPLICATE_EVIDENCE_ID")
        else:
            seen_ids.add(evidence_id)

        missing_fields = [key for key in _REQUIRED_PROVENANCE if key not in record]
        if missing_fields:
            record_findings.append("MISSING_PROVENANCE_FIELDS")
            findings.append({
                "severity": "high",
                "code": "MISSING_PROVENANCE_FIELDS",
                "evidence_id": evidence_id,
                "fields": missing_fields,
                "message": "Required acquisition metadata is missing.",
            })

        expected_hash = record.get("sha256")
        if not isinstance(expected_hash, str) or not _SHA256_RE.fullmatch(expected_hash):
            record_findings.append("INVALID_SHA256_FORMAT")
            findings.append({
                "severity": "critical",
                "code": "INVALID_SHA256_FORMAT",
                "evidence_id": evidence_id,
                "message": "The recorded SHA-256 value is missing or malformed.",
            })

        acquired_at = record.get("acquired_at")
        try:
            if not isinstance(acquired_at, str):
                raise ValueError()
            datetime.fromisoformat(acquired_at.replace("Z", "+00:00"))
        except ValueError:
            record_findings.append("INVALID_ACQUISITION_TIMESTAMP")
            findings.append({
                "severity": "high",
                "code": "INVALID_ACQUISITION_TIMESTAMP",
                "evidence_id": evidence_id,
                "message": "Acquisition timestamp is missing or invalid.",
            })

        stored_value = record.get("stored_path")
        stored_path = Path(stored_value) if isinstance(stored_value, str) and stored_value else None
        if stored_path is None or not _is_within(stored_path, evidence_dir):
            record_findings.append("STORED_PATH_OUTSIDE_EVIDENCE_DIRECTORY")
            findings.append({
                "severity": "critical",
                "code": "STORED_PATH_OUTSIDE_EVIDENCE_DIRECTORY",
                "evidence_id": evidence_id,
                "message": "Stored evidence path is missing or resolves outside this case's Evidence directory.",
            })
            stored_path = None

        calculated_hash = None
        actual_size = None
        file_status = "NOT_CHECKED"
        if stored_path is not None:
            if not stored_path.is_file():
                file_status = "MISSING"
                record_findings.append("EVIDENCE_FILE_MISSING")
                findings.append({
                    "severity": "critical",
                    "code": "EVIDENCE_FILE_MISSING",
                    "evidence_id": evidence_id,
                    "message": "Registered evidence file is missing.",
                })
            else:
                try:
                    actual_size = stored_path.stat().st_size
                    calculated_hash = _sha256(stored_path)
                    if isinstance(expected_hash, str) and _SHA256_RE.fullmatch(expected_hash):
                        file_status = "VERIFIED" if calculated_hash == expected_hash.lower() else "MODIFIED"
                        if file_status == "MODIFIED":
                            record_findings.append("SHA256_MISMATCH")
                            findings.append({
                                "severity": "critical",
                                "code": "SHA256_MISMATCH",
                                "evidence_id": evidence_id,
                                "expected_sha256": expected_hash,
                                "calculated_sha256": calculated_hash,
                                "message": "Stored evidence does not match its acquisition hash.",
                            })
                    else:
                        file_status = "UNVERIFIABLE"
                    expected_size = record.get("file_size_bytes")
                    if isinstance(expected_size, int) and actual_size != expected_size:
                        record_findings.append("FILE_SIZE_MISMATCH")
                        findings.append({
                            "severity": "high",
                            "code": "FILE_SIZE_MISMATCH",
                            "evidence_id": evidence_id,
                            "expected_size_bytes": expected_size,
                            "actual_size_bytes": actual_size,
                            "message": "Stored evidence size differs from the registry.",
                        })
                except OSError as error:
                    file_status = "COLLECTION_ERROR"
                    record_findings.append("EVIDENCE_READ_ERROR")
                    findings.append({
                        "severity": "high",
                        "code": "EVIDENCE_READ_ERROR",
                        "evidence_id": evidence_id,
                        "message": str(error),
                    })

        evidence_results.append({
            "evidence_id": evidence_id,
            "file_status": file_status,
            "expected_sha256": expected_hash,
            "calculated_sha256": calculated_hash,
            "expected_size_bytes": record.get("file_size_bytes"),
            "actual_size_bytes": actual_size,
            "record_findings": record_findings,
        })

    audit_result = _validate_audit_chain(audit_file)
    if audit_result["status"] != "VALID":
        findings.append({
            "severity": "critical" if audit_result["status"] in {"INVALID", "MISSING"} else "high",
            "code": "AUDIT_CHAIN_" + audit_result["status"],
            "message": "The audit trail did not pass integrity validation.",
            "issue_count": len(audit_result.get("issues", [])),
        })

    # Ensure every registered evidence item has an acquisition audit event
    # whose hash and filename match the registry.
    audit_events = []
    if audit_file.is_file():
        try:
            for raw_line in audit_file.read_text(encoding="utf-8").splitlines():
                if raw_line.strip():
                    event = json.loads(raw_line)
                    if isinstance(event, dict):
                        audit_events.append(event)
        except (OSError, json.JSONDecodeError):
            audit_events = []

    for record in records:
        if not isinstance(record, dict):
            continue
        evidence_id = record.get("evidence_id")
        matching = [
            event for event in audit_events
            if event.get("action") == "EVIDENCE_ACQUIRED"
            and isinstance(event.get("details"), dict)
            and event["details"].get("evidence_id") == evidence_id
        ]
        if not matching:
            findings.append({
                "severity": "high",
                "code": "ACQUISITION_AUDIT_EVENT_MISSING",
                "evidence_id": evidence_id,
                "message": "No matching EVIDENCE_ACQUIRED audit event was found.",
            })
        elif not any(
            event["details"].get("sha256") == record.get("sha256")
            for event in matching
        ):
            findings.append({
                "severity": "high",
                "code": "ACQUISITION_AUDIT_HASH_MISMATCH",
                "evidence_id": evidence_id,
                "message": "Acquisition audit event hash does not match the registry.",
            })

    # Verify per-record commitments and the most recent whole-registry snapshot.
    record_commitment_events = {}
    registry_snapshot_events = []
    for event in audit_events:
        details = event.get("details") if isinstance(event, dict) else None
        if not isinstance(details, dict):
            continue
        if event.get("action") in {"EVIDENCE_ACQUIRED", "EVIDENCE_REGISTRY_RECORD_SEALED"}:
            eid = details.get("evidence_id")
            digest = details.get("evidence_record_sha256") or details.get("record_sha256")
            if isinstance(eid, str) and isinstance(digest, str):
                record_commitment_events.setdefault(eid, []).append({"hash": digest, "event": event})
        if event.get("action") in {"EVIDENCE_ACQUIRED", "EVIDENCE_REGISTRY_SEALED"} and isinstance(details.get("registry_sha256"), str):
            registry_snapshot_events.append(event)

    for record in records:
        if not isinstance(record, dict):
            continue
        eid = record.get("evidence_id")
        commitments = record_commitment_events.get(eid, [])
        if not commitments:
            findings.append({
                "severity": "medium",
                "code": "REGISTRY_RECORD_UNSEALED",
                "evidence_id": eid,
                "message": "No audited metadata commitment exists for this registry record. Seal the current registry after reviewing it.",
            })
            continue
        latest_commitment = commitments[-1]["hash"]
        current_record_hash = _canonical_sha256(record)
        if not hmac.compare_digest(latest_commitment.lower(), current_record_hash):
            findings.append({
                "severity": "critical",
                "code": "REGISTRY_RECORD_HASH_MISMATCH",
                "evidence_id": eid,
                "expected_record_sha256": latest_commitment,
                "calculated_record_sha256": current_record_hash,
                "message": "Evidence registry metadata differs from its latest audited record commitment.",
            })

    if registry_snapshot_events and isinstance(records, list):
        latest_snapshot = registry_snapshot_events[-1].get("details", {}).get("registry_sha256")
        current_snapshot = _canonical_sha256(records)
        if not hmac.compare_digest(latest_snapshot.lower(), current_snapshot):
            findings.append({
                "severity": "critical",
                "code": "REGISTRY_SNAPSHOT_HASH_MISMATCH",
                "expected_registry_sha256": latest_snapshot,
                "calculated_registry_sha256": current_snapshot,
                "message": "The current evidence registry differs from its latest audited snapshot commitment.",
            })
    elif isinstance(records, list):
        findings.append({
            "severity": "medium",
            "code": "REGISTRY_SNAPSHOT_UNSEALED",
            "message": "No audited whole-registry snapshot commitment exists. Seal the registry after reviewing its contents.",
        })

    critical_count = sum(item["severity"] == "critical" for item in findings)
    high_count = sum(item["severity"] == "high" for item in findings)
    status = "PASS" if not findings else ("FAIL" if critical_count else "REVIEW_REQUIRED")

    return {
        "validation_version": "1.1.0",
        "status": status,
        "registry_integrity": {
            "status": "VALID" if not any(item["code"].startswith("REGISTRY_") and item["severity"] == "critical" for item in findings) and not any(item["code"] in {"REGISTRY_RECORD_UNSEALED", "REGISTRY_SNAPSHOT_UNSEALED"} for item in findings) else ("INVALID" if any(item["code"].startswith("REGISTRY_") and item["severity"] == "critical" for item in findings) else "UNSEALED"),
            "record_commitment_count": sum(1 for item in records if isinstance(item, dict) and record_commitment_events.get(item.get("evidence_id"))),
            "snapshot_commitment_present": bool(registry_snapshot_events),
        },
        "case_directory": str(case_dir),
        "evidence_count": len(records),
        "evidence": evidence_results,
        "audit_chain": audit_result,
        "summary": {
            "finding_count": len(findings),
            "critical_count": critical_count,
            "high_count": high_count,
            "verified_files": sum(item["file_status"] == "VERIFIED" for item in evidence_results),
            "modified_files": sum(item["file_status"] == "MODIFIED" for item in evidence_results),
            "missing_files": sum(item["file_status"] == "MISSING" for item in evidence_results),
        },
        "findings": findings,
        "limitations": [
            "This validator is read-only and validates files currently stored in the case Evidence directory.",
            "It cannot prove that the acquisition source was authentic, complete, or correctly identified.",
            "For API uploads, the original source is not retained by the current upload workflow; the recorded hash represents the received upload.",
            "A matching SHA-256 value establishes byte-for-byte consistency with the recorded hash, not authorship or truth.",
            "A valid local hash chain is not tamper-proof if an attacker can rewrite the entire audit log and all dependent hashes.",
            "This is a logical file-level integrity check, not a forensic disk image or independent acquisition verification.",
        ],
    }
