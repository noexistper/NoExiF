import hashlib
import importlib.util
import json
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / 'backend' / 'app' / 'privileged_forensics_service.py'
spec = importlib.util.spec_from_file_location('audit_stage17_test_module', MODULE_PATH)
mod = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def make_evidence(tmp_path):
    log = tmp_path / 'service_audit.jsonl'
    head = tmp_path / 'service_audit.head.json'
    legacy = b'{"status":"LEGACY"}\n'
    log.write_bytes(legacy)
    legacy_hash = hashlib.sha256(legacy).hexdigest()
    head.write_text(json.dumps({"format_version": 1, "legacy_bytes": len(legacy),
                                "legacy_sha256": legacy_hash, "sequence": 0,
                                "head_hash": legacy_hash}), encoding='utf-8')
    return log, head


def test_valid_report_is_structured_and_read_only(tmp_path):
    log, head = make_evidence(tmp_path)
    before = (log.read_bytes(), head.read_bytes())
    report = mod.audit_integrity_report(log, head)
    assert report['status'] == 'VALID' and report['valid'] is True
    assert report['failure_code'] is None
    assert report['chained_events'] == 0
    assert (log.read_bytes(), head.read_bytes()) == before


def test_missing_checkpoint_is_unavailable_and_not_created(tmp_path):
    log = tmp_path / 'service_audit.jsonl'
    log.write_text('{"status":"legacy"}\n', encoding='utf-8')
    head = tmp_path / 'missing.head.json'
    report = mod.audit_integrity_report(log, head)
    assert report['status'] == 'UNAVAILABLE'
    assert report['failure_code'] == 'EVIDENCE_FILE_MISSING'
    assert not head.exists()


def test_truncated_chain_is_incomplete(tmp_path):
    log, head = make_evidence(tmp_path)
    event = {"sequence": 1, "previous_hash": hashlib.sha256(log.read_bytes()).hexdigest(), "status": "OK"}
    digest = hashlib.sha256(mod._canonical_json(event)).hexdigest()
    event['event_hash'] = digest
    log.write_bytes(log.read_bytes() + mod._canonical_json(event) + b'\n')
    checkpoint = json.loads(head.read_text())
    checkpoint.update(sequence=1, head_hash=digest)
    head.write_text(json.dumps(checkpoint), encoding='utf-8')
    log.write_bytes(log.read_bytes()[:len(log.read_bytes()) - 5])
    report = mod.audit_integrity_report(log, head)
    assert report['status'] == 'INCOMPLETE'


def test_invalid_event_reports_first_failing_sequence(tmp_path):
    log, head = make_evidence(tmp_path)
    event = {"sequence": 1, "previous_hash": hashlib.sha256(log.read_bytes()).hexdigest(), "status": "OK"}
    digest = hashlib.sha256(mod._canonical_json(event)).hexdigest()
    event['event_hash'] = '0' * 64
    log.write_bytes(log.read_bytes() + mod._canonical_json(event) + b'\n')
    checkpoint = json.loads(head.read_text())
    checkpoint.update(sequence=1, head_hash=digest)
    head.write_text(json.dumps(checkpoint), encoding='utf-8')
    report = mod.audit_integrity_report(log, head)
    assert report['status'] == 'CORRUPTED'
    assert report['failure_code'] == 'EVENT_HASH_MISMATCH'
    assert report['first_failing_event'] == 1


def test_export_copies_evidence_and_does_not_modify_sources(tmp_path):
    log, head = make_evidence(tmp_path)
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (log, head)}
    target = tmp_path / 'export'
    result = mod.export_audit_evidence(target, log, head)
    assert result['source_verification']['valid'] is True
    assert len(result['copied_files']) == 2
    assert (target / 'evidence_export_manifest.json').is_file()
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (log, head)}
    assert before == after
