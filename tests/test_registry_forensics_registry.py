from pathlib import Path
from backend.app.windows_tests import system_inventory as registry
from backend.app.windows_tests import registry_forensics

def test_registry_category_contains_fifteen_unique_tests():
    items=[x for x in registry.list_tests() if x["category"]=="REG"]
    assert len(items)==15
    assert [x["test_id"] for x in items]==[f"REG-{i:03d}" for i in range(1,16)]
    assert len({x["test_id"] for x in registry.list_tests()})==len(registry.list_tests())

def test_all_registry_tests_have_read_only_allowlisted_runners():
    for item in registry_forensics.TEST_DEFINITIONS:
        assert item["test_id"] in registry_forensics.RUNNERS
        assert item["risk"]=="read_only"

def test_registry_runner_fixed_query_and_version(monkeypatch):
    calls=[]
    monkeypatch.setattr(registry_forensics,"_is_windows",lambda:True)
    monkeypatch.setattr(registry_forensics,"_powershell_json",lambda command,timeout=45: calls.append(command) or {"hive_count":5,"hives":[]})
    result=registry_forensics.run_reg_001()
    assert result["collection"]["status"]=="completed"
    assert result["test"]["collector_version"]=="1.0.0"
    assert result["data"]["hive_count"]==5
    assert "System32\\config" in calls[0]

def test_registry_runner_non_windows_unsupported(monkeypatch):
    monkeypatch.setattr(registry_forensics,"_is_windows",lambda:False)
    assert registry_forensics.run_reg_001()["collection"]["status"]=="unsupported_platform"

def test_registry_category_preserves_prior_categories():
    categories={x["category"] for x in registry.list_tests()}
    assert categories=={"SYS","ACC","PROC","FILE","REG","EVT","USB","NET","PER","MAL","WEB","COM","MEM","SVC","SEC","TL","EVD"}
    assert len(registry.list_tests())==229
    assert registry.get_test_definition("REG-015") is not None

def test_sensitive_registry_collectors_withhold_raw_values():
    source=Path(registry_forensics.__file__).read_text()
    assert "command_data_returned=$false" in source
    assert "instance_identifiers_exposed=$false" in source
    assert "image_path_values_exposed=$false" in source
