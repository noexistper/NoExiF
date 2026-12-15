import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CASE = ROOT / "cases" / "NOEXIF-2026-0005_empty-evidence-test"

def canonical_hash(value, ensure_ascii=False):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=ensure_ascii).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

print("=== COLLECTION RESULT INTEGRITY ===")
all_results_ok = True
for test_id in ("TEST-001", "TEST-002"):
    matches = list((CASE / "Tests").glob(f"{test_id}_*/analysis_results.json"))
    if len(matches) != 1:
        print(f"{test_id}: expected exactly one results file, found {len(matches)}")
        all_results_ok = False
        continue
    data = json.loads(matches[0].read_text(encoding="utf-8"))
    results = data.get("results", {})
    integrity = results.get("integrity", {})
    result_object = results.get("result")
    stored = integrity.get("result_sha256")
    supported_type = isinstance(result_object, (dict, list))
    computed = canonical_hash(result_object, ensure_ascii=False) if supported_type else None
    ok = bool(stored and computed and stored == computed)
    all_results_ok = all_results_ok and ok
    print(f"{test_id}:")
    print(f"  Result type: {type(result_object).__name__}")
    print(f"  Stored:      {stored}")
    print(f"  Computed:    {computed}")
    print(f"  MATCH:       {ok}")
    if isinstance(result_object, list):
        print(f"  Items:       {len(result_object)}")
    elif isinstance(result_object, dict):
        print(f"  Fields:      {len(result_object)}")

print("\n=== CASE AUDIT CHAIN ===")
audit_file = CASE / "Audit_Trail" / "audit.jsonl"
chain_ok = True
previous_hash = None
event_count = 0
if not audit_file.is_file():
    print(f"Audit file missing: {audit_file}")
    chain_ok = False
else:
    for line_number, line in enumerate(audit_file.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        event_count += 1
        try:
            event = json.loads(line)
            claimed = event.get("event_hash")
            link = event.get("previous_event_hash")
            body = {key: value for key, value in event.items() if key != "event_hash"}
            # Mirrors case_manager.py's json.dumps(... sort_keys=True, separators=(",", ":"))
            computed = canonical_hash(body, ensure_ascii=True)
            hash_ok = claimed == computed
            link_ok = link == previous_hash
            chain_ok = chain_ok and hash_ok and link_ok
            print(f"{line_number}: {event.get('action', 'UNKNOWN')} hash_ok={hash_ok} link_ok={link_ok}")
            previous_hash = claimed
        except Exception as exc:
            chain_ok = False
            print(f"{line_number}: INVALID EVENT: {exc}")

print(f"\nAudit events: {event_count}")
print(f"AUDIT_CHAIN_VALID: {chain_ok}")
print(f"RESULT_DIGESTS_VALID: {all_results_ok}")
print(f"OVERALL: {all_results_ok and chain_ok}")
raise SystemExit(0 if all_results_ok and chain_ok else 1)
