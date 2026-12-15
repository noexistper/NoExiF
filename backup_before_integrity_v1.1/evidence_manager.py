
import hashlib
import json
import shutil
import uuid
import hmac

from datetime import datetime, timezone
from pathlib import Path

from backend.app.case_manager import record_audit_event


def _canonical_sha256(value) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _is_within(path: Path, parent: Path) -> bool:
    try:
        Path(path).resolve(strict=False).relative_to(Path(parent).resolve(strict=True))
        return True
    except (ValueError, OSError):
        return False


def calculate_sha256(file_path: Path) -> str:
    """Calculate the SHA-256 hash of a file without modifying it."""

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {file_path}")

    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def load_evidence_registry(evidence_dir: Path) -> list:
    """Load the case evidence registry."""

    registry_file = evidence_dir / "evidence_registry.json"

    if not registry_file.exists():
        return []

    try:
        registry = json.loads(
            registry_file.read_text(encoding="utf-8")
        )
    except (json.JSONDecodeError, OSError) as error:
        raise ValueError("Evidence registry cannot be read.") from error

    if not isinstance(registry, list):
        raise ValueError("Evidence registry must contain a list.")

    return registry


def save_evidence_registry(evidence_dir: Path, registry: list):
    """Save the case evidence registry."""

    registry_file = evidence_dir / "evidence_registry.json"
    temporary_file = evidence_dir / "evidence_registry.tmp"

    temporary_file.write_text(
        json.dumps(registry, indent=4),
        encoding="utf-8"
    )

    temporary_file.replace(registry_file)


def acquire_evidence(
    case_dir: Path,
    source_path: Path,
    evidence_description: str = "",
    investigator: str = "Unassigned",
    acquisition_source: str | None = None,
    acquisition_method: str = "LOCAL_FILE",
) -> dict:
    """
    Copy evidence into a case, verify its SHA-256 hash,
    register its metadata, and record an audit event.

    When acquisition_source is supplied, source_path is treated
    as an intermediate acquisition file, not the original source.
    """

    case_dir = Path(case_dir)
    source_path = Path(source_path)

    if not source_path.is_file():
        raise FileNotFoundError("Source evidence file does not exist.")

    case_information = case_dir / "Case_Information" / "case.json"
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"

    if not case_information.is_file() or not audit_file.is_file():
        raise ValueError("Invalid case directory.")

    evidence_dir = case_dir / "Evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    evidence_id = f"EVD-{uuid.uuid4().hex[:12].upper()}"

    evidence_folder = evidence_dir / evidence_id
    evidence_folder.mkdir()

    original_hash = calculate_sha256(source_path)
    destination_path = evidence_folder / source_path.name

    registry_file = evidence_dir / "evidence_registry.json"
    registry_before = (
        registry_file.read_bytes()
        if registry_file.exists()
        else None
    )

    resolved_source = str(source_path.resolve())

    # An explicit acquisition source means the supplied file may
    # be an intermediate upload rather than the original source.
    if acquisition_source is None:
        recorded_source_path = resolved_source
        recorded_acquisition_source = resolved_source
    else:
        recorded_source_path = None
        recorded_acquisition_source = acquisition_source

    try:
        shutil.copy2(source_path, destination_path)

        copied_hash = calculate_sha256(destination_path)

        if original_hash != copied_hash:
            raise ValueError("Evidence integrity verification failed.")

        evidence_record = {
            "evidence_id": evidence_id,
            "filename": source_path.name,
            "description": evidence_description,
            "source_path": recorded_source_path,
            "acquisition_source": recorded_acquisition_source,
            "acquisition_method": acquisition_method,
            "stored_path": str(destination_path.resolve()),
            "sha256": original_hash,
            "file_size_bytes": source_path.stat().st_size,
            "acquired_at": datetime.now(timezone.utc).isoformat(),
            "investigator": investigator,
            "integrity_verified": True,
            "status": "ACQUIRED",
        }

        registry = load_evidence_registry(evidence_dir)

        if any(
            item.get("evidence_id") == evidence_id
            for item in registry
        ):
            raise ValueError("Duplicate evidence ID.")

        registry.append(evidence_record)
        save_evidence_registry(evidence_dir, registry)

        record_audit_event(
            case_dir=case_dir,
            action="EVIDENCE_ACQUIRED",
            actor=investigator,
            details={
                "evidence_id": evidence_id,
                "filename": source_path.name,
                "sha256": original_hash,
                "acquisition_source": recorded_acquisition_source,
                "acquisition_method": acquisition_method,
                "integrity_verified": True,
                "evidence_record_sha256": _canonical_sha256(evidence_record),
                "registry_sha256": _canonical_sha256(registry),
                "registry_record_count": len(registry),
                "commitment_version": "1.1.0",
            }
        )

        return evidence_record

    except Exception:
        shutil.rmtree(evidence_folder, ignore_errors=True)

        if registry_before is None:
            registry_file.unlink(missing_ok=True)
        else:
            registry_file.write_bytes(registry_before)

        raise


def verify_evidence_integrity(
    case_dir: Path,
    evidence_id: str,
    investigator: str = "Unassigned",
) -> dict:
    """Independently re-hash a stored evidence file and audit the attempt.

    The operation is read-only with respect to evidence and registry files.
    It detects path escape, missing files, byte changes, size changes and
    files that appear to change while they are being hashed.
    """
    case_dir = Path(case_dir).resolve()
    evidence_dir = case_dir / "Evidence"
    case_information = case_dir / "Case_Information" / "case.json"
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"
    if not case_information.is_file() or not audit_file.is_file():
        raise ValueError("Invalid case directory.")

    registry = load_evidence_registry(evidence_dir)
    evidence_record = next(
        (item for item in registry if isinstance(item, dict) and item.get("evidence_id") == evidence_id),
        None,
    )
    if evidence_record is None:
        raise ValueError(f"Evidence not found: {evidence_id}")

    expected_hash = evidence_record.get("sha256")
    expected_size = evidence_record.get("file_size_bytes")
    stored_value = evidence_record.get("stored_path")
    verification_id = f"VER-{uuid.uuid4().hex[:12].upper()}"
    verified_at = datetime.now(timezone.utc).isoformat()
    calculated_hash = None
    actual_size = None
    status = "UNVERIFIABLE"
    message = "Evidence could not be verified because required metadata is invalid."
    before = after = None

    try:
        stored_path = Path(stored_value) if isinstance(stored_value, str) and stored_value else None
    except (TypeError, ValueError):
        stored_path = None

    if stored_path is None or not _is_within(stored_path, evidence_dir):
        status = "UNSAFE_PATH"
        message = "Stored evidence path is missing or resolves outside this case's Evidence directory."
    elif not stored_path.is_file():
        status = "MISSING"
        message = "Stored evidence file is missing."
    elif not isinstance(expected_hash, str) or len(expected_hash) != 64:
        status = "UNVERIFIABLE"
        message = "The registry does not contain a valid acquisition SHA-256 value."
    else:
        try:
            before = stored_path.stat()
            actual_size = before.st_size
            calculated_hash = calculate_sha256(stored_path)
            after = stored_path.stat()
            stable_before = (before.st_size, before.st_mtime_ns, getattr(before, "st_ino", None))
            stable_after = (after.st_size, after.st_mtime_ns, getattr(after, "st_ino", None))
            if stable_before != stable_after:
                status = "UNSTABLE"
                message = "Evidence metadata changed while hashing; repeat verification under controlled conditions."
            elif calculated_hash.lower() != expected_hash.lower():
                status = "MODIFIED"
                message = "Evidence hash differs from the recorded acquisition hash."
            elif isinstance(expected_size, int) and actual_size != expected_size:
                status = "SIZE_MISMATCH"
                message = "Evidence hash matches but the recorded file size does not."
            else:
                status = "VERIFIED"
                message = "Independent SHA-256 re-verification matched the recorded acquisition hash."
        except OSError as error:
            status = "READ_ERROR"
            message = f"Evidence could not be read during verification: {error}"

    result = {
        "verification_id": verification_id,
        "evidence_id": evidence_id,
        "status": status,
        "original_sha256": expected_hash,
        "calculated_sha256": calculated_hash,
        "expected_size_bytes": expected_size,
        "actual_size_bytes": actual_size,
        "verified_at": verified_at,
        "investigator": investigator,
        "verification_method": "INDEPENDENT_SHA256_REHASH",
        "message": message,
    }
    record_audit_event(
        case_dir=case_dir,
        action="EVIDENCE_INTEGRITY_VERIFIED",
        actor=investigator,
        details=result,
    )
    return result
