from app.privileged_forensics_client import request_privileged_operation

print("=== PRIVILEGED SERVICE OUTAGE TEST ===")
try:
    result = request_privileged_operation("system_summary")
    print("UNEXPECTED SUCCESS:", result)
    print("FAILURE_HANDLING: FAIL")
    raise SystemExit(1)
except Exception as exc:
    print("EXPECTED FAILURE:", type(exc).__name__, str(exc))
    print("FAILURE_HANDLING: PASS")
