
import hashlib
import json
import re
import uuid

from datetime import datetime, timezone
from pathlib import Path


# Main case storage directory
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CASES_DIR = PROJECT_ROOT / "cases"


def current_timestamp():
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def make_slug(name: str) -> str:
    """Convert a case name into a safe folder name."""
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", name.strip())
    return slug.strip("-").lower() or "unnamed-case"


def get_next_case_number(cases_dir: Path) -> str:
    """Generate the next case number for the current year."""
    year = datetime.now(timezone.utc).year
    prefix = f"NOEXIF-{year}-"
    highest_number = 0

    for folder in cases_dir.iterdir():
        if not folder.is_dir() or not folder.name.startswith(prefix):
            continue

        match = re.match(
            rf"^NOEXIF-{year}-(\d{{4}})_",
            folder.name
        )

        if match:
            highest_number = max(
                highest_number,
                int(match.group(1))
            )

    return f"{prefix}{highest_number + 1:04d}"


def record_audit_event(
    case_dir: Path,
    action: str,
    actor: str,
    details: dict
):
    """Append an event to the case's hash-linked audit log."""
    audit_file = case_dir / "Audit_Trail" / "audit.jsonl"

    previous_hash = None

    if audit_file.exists():
        with audit_file.open("r", encoding="utf-8") as file:
            for line in file:
                if line.strip():
                    previous_event = json.loads(line)
                    previous_hash = previous_event["event_hash"]

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": current_timestamp(),
        "action": action,
        "actor": actor,
        "details": details,
        "previous_event_hash": previous_hash,
    }

    canonical_event = json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":")
    )

    event["event_hash"] = hashlib.sha256(
        canonical_event.encode("utf-8")
    ).hexdigest()

    with audit_file.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")

    return event


def create_case(
    case_name: str,
    description: str = "",
    investigator: str = "Unassigned",
    cases_dir: Path | str | None = None
):
    """Create a new investigation case and its folder structure."""

    if not case_name or not case_name.strip():
        raise ValueError("Case name cannot be empty.")

    storage_dir = Path(cases_dir) if cases_dir else DEFAULT_CASES_DIR
    storage_dir.mkdir(parents=True, exist_ok=True)

    case_number = get_next_case_number(storage_dir)
    slug = make_slug(case_name)

    case_dir = storage_dir / f"{case_number}_{slug}"

    case_dir.mkdir()

    folders = [
        "Case_Information",
        "Evidence",
        "Tests",
        "Audit_Trail",
        "Final_Report",
    ]

    for folder in folders:
        (case_dir / folder).mkdir()

    case_information = {
        "case_number": case_number,
        "case_name": case_name.strip(),
        "description": description,
        "investigator": investigator,
        "status": "open",
        "created_at": current_timestamp(),
        "updated_at": current_timestamp(),
    }

    information_file = (
        case_dir / "Case_Information" / "case.json"
    )

    information_file.write_text(
        json.dumps(case_information, indent=4),
        encoding="utf-8"
    )

    record_audit_event(
        case_dir=case_dir,
        action="CASE_CREATED",
        actor=investigator,
        details={
            "case_number": case_number,
            "case_name": case_name.strip(),
        }
    )

    return {
        "case_number": case_number,
        "case_name": case_name.strip(),
        "case_path": str(case_dir),
        "status": "open",
    }
