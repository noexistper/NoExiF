import json
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8000"
CASE_NUMBER = "NOEXIF-2026-0005"
CASE_DIR = Path(__file__).resolve().parent / "cases" / "NOEXIF-2026-0005_empty-evidence-test"
TESTS_DIR = CASE_DIR / "Tests"
AUDIT_FILE = CASE_DIR / "Audit_Trail" / "audit.jsonl"

def snapshot():
    tests = sorted(p.name for p in TESTS_DIR.iterdir()) if TESTS_DIR.exists() else []
    audit_lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines() if AUDIT_FILE.exists() else []
    return tests, audit_lines

def post(path, body):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return response.status, raw
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"

print("=== STAGE 6.15.14 API ISOLATION TESTS ===")
before_tests, before_audit = snapshot()
checks = []

status, body = post(
    f"/cases/{CASE_NUMBER}/privileged-collections/execute_command",
    {"investigator": "Isolation Security Test"},
)
ok = status == 400
checks.append(ok)
print(f"Unsupported operation: HTTP {status} | {'PASS' if ok else 'FAIL'}")
print(f"  Response: {body[:300]}")

status, body = post(
    "/cases/INVALID-CASE-NUMBER/privileged-collections/system_summary",
    {"investigator": "Isolation Security Test"},
)
ok = status == 400
checks.append(ok)
print(f"Invalid case number:   HTTP {status} | {'PASS' if ok else 'FAIL'}")
print(f"  Response: {body[:300]}")

status, body = post(
    "/cases/NOEXIF-2099-9999/privileged-collections/system_summary",
    {"investigator": "Isolation Security Test"},
)
ok = status == 404
checks.append(ok)
print(f"Unknown case number:   HTTP {status} | {'PASS' if ok else 'FAIL'}")
print(f"  Response: {body[:300]}")

after_tests, after_audit = snapshot()
tests_unchanged = before_tests == after_tests
audit_unchanged = before_audit == after_audit
no_success_event_added = len(after_audit) == len(before_audit) and not any(
    "PRIVILEGED_COLLECTION_RECORDED" in line
    for line in after_audit[len(before_audit):]
)
checks.extend([tests_unchanged, audit_unchanged, no_success_event_added])

print("\n=== CASE PRESERVATION ===")
print(f"Test folders unchanged:       {tests_unchanged}")
print(f"Audit log unchanged:          {audit_unchanged}")
print(f"No success event appended:    {no_success_event_added}")
print(f"Existing test folders:        {len(after_tests)}")
print(f"Existing audit events:        {len(after_audit)}")

passed = all(checks)
print(f"\nAPI_ISOLATION_TEST: {'PASS' if passed else 'FAIL'} ({sum(checks)}/{len(checks)} checks)")
raise SystemExit(0 if passed else 1)
