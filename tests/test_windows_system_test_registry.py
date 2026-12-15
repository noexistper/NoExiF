from fastapi.testclient import TestClient

from app.main import app
from app.windows_tests import system_inventory


client = TestClient(app)


def test_registry_contains_system_account_process_and_filesystem_tests():
    tests = system_inventory.list_tests()
    assert len(tests) == len(system_inventory.RUNNERS) == 229
    assert [item["test_id"] for item in tests[:12]] == [f"SYS-{i:03d}" for i in range(1, 13)]
    assert [item["test_id"] for item in tests[12:27]] == [f"ACC-{i:03d}" for i in range(1, 16)]
    assert [item["test_id"] for item in tests[27:42]] == [f"PROC-{i:03d}" for i in range(1, 16)]
    assert [item["test_id"] for item in tests[42:62]] == [f"FILE-{i:03d}" for i in range(1, 21)]
    assert len({item["test_id"] for item in tests}) == len(tests)
    assert all(item["risk"] == "read_only" for item in tests)


def test_registry_endpoint_lists_all_sixty_two_tests():
    response = client.get("/forensics/tests")
    assert response.status_code == 200
    body = response.json()
    tests = system_inventory.list_tests()
    assert body["count"] == len(tests) == 229
    assert body["registry_version"] == "2.0.0"
    assert body["categories"] == sorted({item["category"] for item in tests})


def test_test_detail_endpoint():
    response = client.get("/forensics/tests/SYS-001")
    assert response.status_code == 200
    assert response.json()["test"]["name"] == "Operating system identification"


def test_unknown_test_returns_404():
    response = client.get("/forensics/tests/SYS-999")
    assert response.status_code == 404


def test_sys001_returns_standard_result_schema():
    result = system_inventory.run_sys_001()
    assert result["test"]["test_id"] == "SYS-001"
    assert result["collection"]["status"] == "completed"
    assert result["data"]["operating_system"]


def test_sys003_returns_host_identity():
    result = system_inventory.run_sys_003()
    assert result["data"]["hostname"]
    assert "fqdn" in result["data"]


def test_sys008_returns_utc_and_local_clock():
    result = system_inventory.run_sys_008()
    assert result["data"]["system_time_utc"].endswith("+00:00")
    assert "system_time_local" in result["data"]
    assert "utc_offset_seconds" in result["data"]


def test_sys011_does_not_return_environment_values(monkeypatch):
    monkeypatch.setenv("NOEXIF_TEST_SECRET_TOKEN", "must-not-appear")
    result = system_inventory.run_sys_011()
    serialized = str(result)
    assert "must-not-appear" not in serialized
    item = next(x for x in result["data"]["variables"] if x["name"] == "NOEXIF_TEST_SECRET_TOKEN")
    assert item["value_collected"] is False
    assert item["classification"] == "sensitive_name"


def test_run_category_returns_one_result_per_registered_test(monkeypatch):
    monkeypatch.setattr(
        system_inventory,
        "RUNNERS",
        {key: (lambda test_id=key: {
            "test": {"test_id": test_id},
            "collection": {"status": "completed", "collected_at_utc": "2026-01-01T00:00:00+00:00"},
            "data": {},
            "limitations": [],
        }) for key in system_inventory.RUNNERS},
    )
    result = system_inventory.run_category("SYS")
    assert result["test_count"] == 12
    assert len(result["results"]) == 12
    assert result["status_counts"] == {"completed": 12}


def test_category_endpoint_rejects_unknown_category():
    response = client.post("/forensics/categories/UNKNOWN/run")
    assert response.status_code == 404


def test_existing_system_information_endpoint_remains_available():
    response = client.get("/forensics/system-information")
    assert response.status_code == 200
    assert response.json()["collection"]["status"] == "completed"


def test_sys009_tolerates_unparseable_installed_on_values(monkeypatch):
    captured = {}

    def fake_powershell(command, timeout=20):
        captured["command"] = command
        return {
            "count": 2,
            "unparsed_date_count": 1,
            "installed_updates": [
                {"HotFixID": "KB123", "InstalledOnRaw": "not-a-date", "InstalledOnUtc": None,
                 "InstalledOnParseStatus": "unparseable"},
                {"HotFixID": "KB124", "InstalledOnRaw": "2026-12-01", "InstalledOnUtc": "2026-12-01T00:00:00Z",
                 "InstalledOnParseStatus": "parsed"},
            ],
        }

    monkeypatch.setattr(system_inventory, "_is_windows", lambda: True)
    monkeypatch.setattr(system_inventory, "_powershell_json", fake_powershell)
    result = system_inventory.run_sys_009()
    assert result["collection"]["status"] == "completed"
    assert result["data"]["update_count"] == 2
    assert result["data"]["unparsed_install_date_count"] == 1
    assert "TryParse" in captured["command"]
    assert "Sort-Object SortDate" in captured["command"]
    assert "Sort-Object InstalledOn " not in captured["command"]


def test_sys002_windows_major_comparison_flags_legacy_product_name():
    assert system_inventory._windows_major_from_name("Windows 10 Pro") == 10
    assert system_inventory._windows_major_from_name("Microsoft Windows 11 Pro") == 11
    assert system_inventory._windows_major_from_name("Windows Server") is None


def test_acc_category_has_fifteen_read_only_tests():
    tests = [item for item in system_inventory.list_tests() if item["category"] == "ACC"]
    assert len(tests) == 15
    assert [item["test_id"] for item in tests] == [f"ACC-{i:03d}" for i in range(1, 16)]
    assert all(item["risk"] == "read_only" for item in tests)


def test_acc015_never_collects_credential_material(monkeypatch):
    from backend.app.windows_tests import account_authentication as acc
    captured = {}
    def fake_powershell(command, timeout=20):
        captured["command"] = command
        return {"credential_material_accessed": False, "lsa_run_as_ppl": 1}
    monkeypatch.setattr(acc, "_is_windows", lambda: True)
    monkeypatch.setattr(acc, "_powershell_json", fake_powershell)
    result = acc.run_acc_015()
    assert result["collection"]["status"] == "completed"
    assert result["data"]["credential_material_accessed"] is False
    assert "Get-ItemProperty" in captured["command"]
    assert "sekurlsa" not in captured["command"].lower()
    assert "password" not in captured["command"].lower()


def test_acc_event_queries_are_bounded_and_read_only(monkeypatch):
    from backend.app.windows_tests import account_authentication as acc
    captured = {}
    def fake_powershell(command, timeout=20):
        captured["command"] = command
        return {"returned_count": 0, "events": []}
    monkeypatch.setattr(acc, "_is_windows", lambda: True)
    monkeypatch.setattr(acc, "_powershell_json", fake_powershell)
    result = acc.run_acc_009()
    assert result["collection"]["status"] == "completed"
    assert "AddDays(-30)" in captured["command"]
    assert "-MaxEvents 200" in captured["command"]
    assert "Remove-Event" not in captured["command"]


def test_proc_category_has_fifteen_read_only_tests():
    tests = [item for item in system_inventory.list_tests() if item["category"] == "PROC"]
    assert len(tests) == 15
    assert [item["test_id"] for item in tests] == [f"PROC-{i:03d}" for i in range(1, 16)]
    assert all(item["risk"] == "read_only" for item in tests)


def test_file_category_has_twenty_read_only_tests():
    tests = [item for item in system_inventory.list_tests() if item["category"] == "FILE"]
    assert len(tests) == 20
    assert [item["test_id"] for item in tests] == [f"FILE-{i:03d}" for i in range(1, 21)]
    assert all(item["risk"] == "read_only" for item in tests)


def test_proc003_redacts_common_secret_like_command_line_arguments(monkeypatch):
    from backend.app.windows_tests import process_execution as proc
    captured = {}
    def fake_powershell(command, timeout=20):
        captured["command"] = command
        return {"process_count": 0, "processes": [], "command_line_redaction_applied": True}
    monkeypatch.setattr(proc, "_is_windows", lambda: True)
    monkeypatch.setattr(proc, "_powershell_json", fake_powershell)
    result = proc.run_proc_003()
    assert result["collection"]["status"] == "completed"
    assert result["data"]["command_line_redaction_applied"] is True
    assert "REDACTED" in captured["command"]


def test_proc007_does_not_collect_powershell_history_contents(monkeypatch):
    from backend.app.windows_tests import process_execution as proc
    captured = {}
    def fake_powershell(command, timeout=20):
        captured["command"] = command
        return {"history_file_contents_collected": False}
    monkeypatch.setattr(proc, "_is_windows", lambda: True)
    monkeypatch.setattr(proc, "_powershell_json", fake_powershell)
    result = proc.run_proc_007()
    assert result["collection"]["status"] == "completed"
    assert result["data"]["history_file_contents_collected"] is False
    assert "Get-Content" not in captured["command"]
