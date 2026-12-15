import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from app import privileged_service_audit_anchor as anchor


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def make_files(tmp_path):
    audit = tmp_path / "service_audit.jsonl"
    head = tmp_path / "service_audit.head.json"
    legacy = b'{"status":"LEGACY"}\n'
    audit.write_bytes(legacy)
    legacy_hash = hashlib.sha256(legacy).hexdigest()
    head.write_bytes(canonical({"format_version": 1, "legacy_bytes": len(legacy),
                                "legacy_sha256": legacy_hash, "sequence": 0,
                                "head_hash": legacy_hash}) + b"\n")
    return audit, head


def append_event(audit, head, status):
    current = json.loads(head.read_text(encoding="utf-8"))
    event = {"status": status, "sequence": current["sequence"] + 1,
             "previous_hash": current["head_hash"]}
    event_hash = hashlib.sha256(canonical(event)).hexdigest()
    event["event_hash"] = event_hash
    with audit.open("ab") as stream:
        stream.write(canonical(event) + b"\n")
    current["sequence"] = event["sequence"]
    current["head_hash"] = event_hash
    head.write_bytes(canonical(current) + b"\n")


def identity():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return private, public


def initialize(tmp_path, audit, head, private, public):
    return anchor.initialize_anchor(audit_path=audit, head_path=head,
        state_path=tmp_path / "broker" / "anchor_state.json",
        receipt_path=tmp_path / "broker" / "latest_signed_anchor.json",
        private_key=private, public_raw=public)


def advance(tmp_path, audit, head, private, public):
    return anchor.advance_anchor(audit_path=audit, head_path=head,
        state_path=tmp_path / "broker" / "anchor_state.json",
        receipt_path=tmp_path / "broker" / "latest_signed_anchor.json",
        private_key=private, public_raw=public)


def test_initialization_signs_verified_current_head_and_is_non_overwritable(tmp_path):
    audit, head = make_files(tmp_path)
    append_event(audit, head, "ONE")
    private, public = identity()
    result = initialize(tmp_path, audit, head, private, public)
    assert result["status"] == "INITIALIZED"
    state = json.loads((tmp_path / "broker" / "anchor_state.json").read_text())
    signed = state["accepted"]
    private.public_key().verify(bytes.fromhex(signed["signature"]), canonical(signed["payload"]))
    with pytest.raises(FileExistsError):
        initialize(tmp_path, audit, head, private, public)


def test_advancement_requires_valid_descendant_and_signs_new_head(tmp_path):
    audit, head = make_files(tmp_path)
    private, public = identity()
    initialize(tmp_path, audit, head, private, public)
    append_event(audit, head, "ONE")
    result = advance(tmp_path, audit, head, private, public)
    assert result["status"] == "ANCHORED"
    assert result["sequence"] == 1
    signed = json.loads((tmp_path / "broker" / "latest_signed_anchor.json").read_text())
    private.public_key().verify(bytes.fromhex(signed["signature"]), canonical(signed["payload"]))


def test_rejects_rollback_to_previous_valid_local_head(tmp_path):
    audit, head = make_files(tmp_path)
    private, public = identity()
    initialize(tmp_path, audit, head, private, public)
    baseline_audit, baseline_head = audit.read_bytes(), head.read_bytes()
    append_event(audit, head, "ONE")
    advance(tmp_path, audit, head, private, public)
    audit.write_bytes(baseline_audit)
    head.write_bytes(baseline_head)
    with pytest.raises(ValueError, match="Rollback"):
        advance(tmp_path, audit, head, private, public)


def test_rejects_rewritten_history_even_when_new_chain_is_valid(tmp_path):
    audit, head = make_files(tmp_path)
    private, public = identity()
    initialize(tmp_path, audit, head, private, public)
    append_event(audit, head, "ONE")
    advance(tmp_path, audit, head, private, public)
    append_event(audit, head, "TWO")
    # Rewrite the first anchored event and recompute a self-consistent two-event chain.
    raw = audit.read_bytes()
    local_head = json.loads(head.read_text())
    legacy_len = local_head["legacy_bytes"]
    prefix = raw[:legacy_len]
    legacy_hash = hashlib.sha256(prefix).hexdigest()
    first = {"status": "REPLACED", "sequence": 1, "previous_hash": legacy_hash}
    first_hash = hashlib.sha256(canonical(first)).hexdigest()
    first["event_hash"] = first_hash
    second = {"status": "TWO", "sequence": 2, "previous_hash": first_hash}
    second_hash = hashlib.sha256(canonical(second)).hexdigest()
    second["event_hash"] = second_hash
    audit.write_bytes(prefix + canonical(first) + b"\n" + canonical(second) + b"\n")
    local_head["head_hash"] = second_hash
    head.write_bytes(canonical(local_head) + b"\n")
    with pytest.raises(ValueError, match="does not descend"):
        advance(tmp_path, audit, head, private, public)


def test_rejects_modified_event_before_signing(tmp_path):
    audit, head = make_files(tmp_path)
    private, public = identity()
    initialize(tmp_path, audit, head, private, public)
    append_event(audit, head, "ONE")
    raw = audit.read_text()
    audit.write_text(raw.replace("ONE", "BAD"))
    with pytest.raises(ValueError, match="hash mismatch"):
        advance(tmp_path, audit, head, private, public)


def test_rejects_broker_state_signature_tampering(tmp_path):
    audit, head = make_files(tmp_path)
    private, public = identity()
    initialize(tmp_path, audit, head, private, public)
    state_path = tmp_path / "broker" / "anchor_state.json"
    state = json.loads(state_path.read_text())
    state["accepted"]["payload"]["head_hash"] = "0" * 64
    state_path.write_bytes(canonical(state))
    append_event(audit, head, "ONE")
    with pytest.raises(ValueError, match="signature is invalid"):
        advance(tmp_path, audit, head, private, public)


def test_public_key_verifies_signed_receipt_and_rejects_tampering(tmp_path):
    audit, head = make_files(tmp_path)
    private, public = identity()
    initialize(tmp_path, audit, head, private, public)
    append_event(audit, head, "ONE")
    advance(tmp_path, audit, head, private, public)
    receipt = json.loads((tmp_path / "broker" / "latest_signed_anchor.json").read_text())
    verified = anchor.verify_signed_record(receipt, public)
    assert verified["sequence"] == 1
    receipt["payload"]["head_hash"] = "f" * 64
    with pytest.raises(ValueError, match="signature verification failed"):
        anchor.verify_signed_record(receipt, public)
