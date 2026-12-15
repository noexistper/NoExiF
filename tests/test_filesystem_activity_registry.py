from backend.app.windows_tests import system_inventory as registry
from backend.app.windows_tests import filesystem_activity


def test_file_registry_contains_twenty_unique_tests():
    items = [x for x in registry.list_tests() if x["category"] == "FILE"]
    assert len(items) == 20
    assert [x["test_id"] for x in items] == [f"FILE-{i:03d}" for i in range(1, 21)]
    assert len({x["test_id"] for x in registry.list_tests()}) == len(registry.list_tests())


def test_all_file_tests_have_allowlisted_read_only_runners():
    for item in filesystem_activity.TEST_DEFINITIONS:
        assert item["test_id"] in filesystem_activity.RUNNERS
        assert item["risk"] == "read_only"


def test_file_runner_uses_fixed_query_and_returns_collector_version(monkeypatch):
    calls = []
    monkeypatch.setattr(filesystem_activity, "_is_windows", lambda: True)
    def fake_query(command, timeout=20):
        calls.append((command, timeout))
        return {"fixed_volume_count": 1, "volumes": []}
    monkeypatch.setattr(filesystem_activity, "_powershell_json", fake_query)
    result = filesystem_activity.run_file_001()
    assert result["collection"]["status"] == "completed"
    assert result["test"]["collector_version"] == "1.0.0"
    assert result["data"]["fixed_volume_count"] == 1
    assert "Get-CimInstance Win32_LogicalDisk" in calls[0][0]


def test_file_runner_marks_non_windows_unsupported(monkeypatch):
    monkeypatch.setattr(filesystem_activity, "_is_windows", lambda: False)
    assert filesystem_activity.run_file_001()["collection"]["status"] == "unsupported_platform"


def test_event_query_is_bounded_and_does_not_claim_universal_audit_coverage(monkeypatch):
    calls = []
    monkeypatch.setattr(filesystem_activity, "_is_windows", lambda: True)
    monkeypatch.setattr(filesystem_activity, "_powershell_json", lambda command, timeout=20: calls.append(command) or {"query_status": "no_matching_events", "returned_count": 0})
    result = filesystem_activity.run_file_009()
    assert result["collection"]["status"] == "completed"
    assert "-MaxEvents 300" in calls[0]
    assert "SACL coverage" in " ".join(result["limitations"])


def test_registry_keeps_prior_categories_and_adds_file():
    categories = {x["category"] for x in registry.list_tests()}
    assert categories == {"SYS", "ACC", "PROC", "FILE", "REG", "EVT", "USB", "NET", "PER", "MAL", "WEB", "COM", "MEM", "SVC", "SEC", "TL", "EVD"}
    assert len(registry.list_tests()) == 229
    assert registry.get_test_definition("FILE-020") is not None
