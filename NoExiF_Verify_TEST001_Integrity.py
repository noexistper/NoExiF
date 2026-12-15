import hashlib
import json
from pathlib import Path

CASE = Path(r"C:\Users\noexi\Music\NoExiF\cases\NOEXIF-2026-0005_empty-evidence-test")
RESULT_FILE = CASE / "Tests" / "TEST-001_privileged-system-summary" / "analysis_results.json"
AUDIT_FILE = CASE / "Audit_Trail" / "audit.jsonl"

def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def main():
    print("=== RESULT INTEGRITY ===")
    document = json.loads(RESULT_FILE.read_text(encoding="utf-8"))
    results = document["results"]
    stored_digest = results["integrity"]["result_sha256"]
    calculated_digest = hashlib.sha256(
        canonical_json(results["result"]).encode("utf-8")
    ).hexdigest()
    result_ok = stored_digest == calculated_digest
    print(f"Stored:    {stored_digest}")
    print(f"Computed:  {calculated_digest}")
    print(f"MATCH:     {result_ok}")

    print("\n=== CASE AUDIT CHAIN ===")
    previous_hash = None
    audit_ok = True
    count = 0
    with AUDIT_FILE.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            event = json.loads(line)
            claimed_hash = event.get("event_hash")
            event_body = {key: value for key, value in event.items() if key != "event_hash"}
            calculated_hash = hashlib.sha256(
                canonical_json(event_body).encode("utf-8")
            ).hexdigest()
            link_ok = event_body.get("previous_event_hash") == previous_hash
            hash_ok = claimed_hash == calculated_hash
            event_ok = hash_ok and link_ok
            audit_ok = audit_ok and event_ok
            count += 1
            print(
                f"{line_number}: {event_body.get('action')} "
                f"hash_ok={hash_ok} link_ok={link_ok}"
            )
            previous_hash = claimed_hash

    print(f"\nAudit events: {count}")
    print(f"AUDIT_CHAIN_VALID: {audit_ok}")
    print(f"OVERALL: {result_ok and audit_ok}")
    if not result_ok or not audit_ok:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
