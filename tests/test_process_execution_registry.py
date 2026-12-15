from backend.app.windows_tests import system_inventory as registry
from backend.app.windows_tests import process_execution


def test_proc_registry_contains_fifteen_unique_tests():
    items = [x for x in registry.list_tests() if x["category"] == "PROC"]
    assert len(items) == 15
    assert [x["test_id"] for x in items] == [f"PROC-{i:03d}" for i in range(1, 16)]
    assert len({x["test_id"] for x in registry.list_tests()}) == len(registry.list_tests())


def test_all_proc_tests_have_allowlisted_runners():
    for item in process_execution.TEST_DEFINITIONS:
        assert item["test_id"] in process_execution.RUNNERS
        assert item["risk"] == "read_only"


def test_proc_runner_uses_fixed_query_and_returns_category_version(monkeypatch):
    calls = []
    monkeypatch.setattr(process_execution, "_is_windows", lambda: True)
    def fake_query(command, timeout=20):
        calls.append((command, timeout))
        return {"process_count": 0, "processes": []}
    monkeypatch.setattr(process_execution, "_powershell_json", fake_query)
    result = process_execution.run_proc_001()
    assert result["collection"]["status"] == "completed"
    assert result["test"]["collector_version"] == "1.0.0"
    assert result["data"]["process_count"] == 0
    assert len(calls) == 1
    assert "Get-CimInstance Win32_Process" in calls[0][0]


def test_proc_runner_marks_non_windows_unsupported(monkeypatch):
    monkeypatch.setattr(process_execution, "_is_windows", lambda: False)
    result = process_execution.run_proc_001()
    assert result["collection"]["status"] == "unsupported_platform"


def test_registry_keeps_sys_and_acc_and_adds_proc():
    categories = {x["category"] for x in registry.list_tests()}
    assert categories == {"SYS", "ACC", "PROC", "FILE", "REG", "EVT", "USB", "NET", "PER", "MAL", "WEB", "COM", "MEM", "SVC", "SEC", "TL", "EVD"}
    assert len(registry.list_tests()) == 229
    assert registry.get_test_definition("PROC-015") is not None
