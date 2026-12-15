import copy
import hashlib
import json
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CASE = ROOT / "cases" / "NOEXIF-2026-0005_empty-evidence-test"
matches = list((CASE / "Tests").glob("TEST-002_*/analysis_results.json"))

if len(matches) != 1:
    raise SystemExit(f"Expected exactly one TEST-002 results file; found {len(matches)}")

source = matches[0]
original_bytes = source.read_bytes()
document = json.loads(original_bytes.decode("utf-8"))
results = document.get("results", {})
original_records = results.get("result")
stored_digest = results.get("integrity", {}).get("result_sha256")

def digest(value):
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()

if not isinstance(original_records, list) or not original_records:
    raise SystemExit("TEST-002 result is not a non-empty list.")
if not stored_digest:
    raise SystemExit("Stored result digest is missing.")

original_digest = digest(original_records)
print("=== ORIGINAL EVIDENCE CHECK ===")
print(f"Records:             {len(original_records)}")
print(f"Stored digest:       {stored_digest}")
print(f"Original digest:     {original_digest}")
print(f"Original valid:      {original_digest == stored_digest}")

if original_digest != stored_digest:
    raise SystemExit("STOP: original evidence digest does not match.")

tampered_records = copy.deepcopy(original_records)
first = tampered_records[0]

if isinstance(first, dict):
    first["__controlled_tamper_test__"] = "MODIFIED"
elif isinstance(first, str):
    tampered_records[0] = first + " [MODIFIED]"
else:
    tampered_records[0] = {"original_value": first, "__controlled_tamper_test__": "MODIFIED"}

tampered_digest = digest(tampered_records)

with tempfile.TemporaryDirectory(prefix="NoExiF_Tamper_Test_") as temp_dir:
    temp_file = Path(temp_dir) / "TEST-002_tampered_copy.json"
    tampered_document = copy.deepcopy(document)
    tampered_document["results"]["result"] = tampered_records
    temp_file.write_text(
        json.dumps(tampered_document, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    reloaded = json.loads(temp_file.read_text(encoding="utf-8"))
    reloaded_digest = digest(reloaded["results"]["result"])
    detected = reloaded_digest != stored_digest

print("\n=== CONTROLLED TAMPER TEST ===")
print(f"Recorded digest:     {stored_digest}")
print(f"Tampered digest:     {tampered_digest}")
print(f"Tampering detected:  {detected}")

original_unchanged = source.read_bytes() == original_bytes
print("\n=== ORIGINAL PRESERVATION ===")
print(f"Original file unchanged: {original_unchanged}")

passed = (original_digest == stored_digest) and detected and original_unchanged
print(f"\nTAMPER_TEST: {'PASS' if passed else 'FAIL'}")
raise SystemExit(0 if passed else 1)
