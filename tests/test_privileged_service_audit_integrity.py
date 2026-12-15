import json
import pytest

from app import privileged_forensics_service as service


def configure_paths(monkeypatch, tmp_path):
    monkeypatch.setattr(service, "AUDIT_PATH", tmp_path / "service_audit.jsonl")
    monkeypatch.setattr(service, "AUDIT_HEAD_PATH", tmp_path / "service_audit.head.json")


def test_legacy_audit_is_preserved_and_pinned(monkeypatch, tmp_path):
    configure_paths(monkeypatch, tmp_path)
    legacy = b'{"status":"OLD_EVENT"}\\n'
    service.AUDIT_PATH.write_bytes(legacy)
    service._append_audit({"status": "NEW_EVENT", "time_unix": 1})
    assert service.AUDIT_PATH.read_bytes().startswith(legacy)
    result = service._verify_audit_integrity()
    assert result["valid"] is True
    assert result["chained_events"] == 1


def test_detects_modified_chained_event(monkeypatch, tmp_path):
    configure_paths(monkeypatch, tmp_path)
    service._append_audit({"status": "ONE"})
    rows = service.AUDIT_PATH.read_text(encoding="utf-8").splitlines()
    event = json.loads(rows[0])
    event["status"] = "ALTERED"
    service.AUDIT_PATH.write_text(json.dumps(event, separators=(",", ":")) + "\\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="integrity failure"):
        service._verify_audit_integrity()


def test_detects_truncated_final_records(monkeypatch, tmp_path):
    configure_paths(monkeypatch, tmp_path)
    service._append_audit({"status": "ONE"})
    service._append_audit({"status": "TWO"})
    rows = service.AUDIT_PATH.read_bytes().splitlines(keepends=True)
    service.AUDIT_PATH.write_bytes(rows[0])
    with pytest.raises(RuntimeError, match="integrity failure"):
        service._verify_audit_integrity()


def test_detects_appended_uncheckpointed_record(monkeypatch, tmp_path):
    configure_paths(monkeypatch, tmp_path)
    service._append_audit({"status": "ONE"})
    with service.AUDIT_PATH.open("ab") as stream:
        stream.write(b'{"status":"UNAUTHORISED"}\\n')
    with pytest.raises(RuntimeError, match="integrity failure"):
        service._verify_audit_integrity()


def test_detects_reordering(monkeypatch, tmp_path):
    configure_paths(monkeypatch, tmp_path)
    service._append_audit({"status": "ONE"})
    service._append_audit({"status": "TWO"})
    rows = service.AUDIT_PATH.read_bytes().splitlines(keepends=True)
    service.AUDIT_PATH.write_bytes(rows[1] + rows[0])
    with pytest.raises(RuntimeError, match="integrity failure"):
        service._verify_audit_integrity()
