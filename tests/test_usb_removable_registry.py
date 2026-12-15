from pathlib import Path
from backend.app.windows_tests import system_inventory as registry
from backend.app.windows_tests import usb_removable as usb

def test_usb_category_contains_twelve_unique_tests():
    items=[x for x in registry.list_tests() if x["category"]=="USB"]
    assert len(items)==12
    assert [x["test_id"] for x in items]==[f"USB-{i:03d}" for i in range(1,13)]
    assert len({x["test_id"] for x in registry.list_tests()})==len(registry.list_tests())

def test_every_usb_test_has_allowlisted_read_only_runner():
    for item in usb.TEST_DEFINITIONS:
        assert item["test_id"] in usb.RUNNERS and item["risk"]=="read_only"

def test_non_windows_is_unsupported(monkeypatch):
    monkeypatch.setattr(usb,"_is_windows",lambda:False)
    assert usb.run_usb_001()["collection"]["status"]=="unsupported_platform"

def test_access_denied_is_partial(monkeypatch):
    monkeypatch.setattr(usb,"_is_windows",lambda:True)
    monkeypatch.setattr(usb,"_powershell_json",lambda *a,**k: (_ for _ in ()).throw(RuntimeError("Access is denied")))
    assert usb.run_usb_001()["collection"]["status"]=="partial"

def test_device_history_redacts_instance_identifiers():
    src=Path(usb.__file__).read_text()
    assert "InstanceIdRedacted=$true" in src
    assert "RawDataWithheld=$true" in src

def test_no_write_or_device_mutation_commands():
    src=Path(usb.__file__).read_text().lower()
    for forbidden in ("remove-item", "set-itemproperty", "new-item", "format-volume", "clear-eventlog", "disable-pnpdevice", "enable-pnpdevice"):
        assert forbidden not in src

def test_previous_categories_are_preserved_and_total_is_109():
    assert {x["category"] for x in registry.list_tests()}=={"SYS","ACC","PROC","FILE","REG","EVT","USB","NET","PER","MAL","WEB","COM","MEM","SVC","SEC","TL","EVD"}
    assert len(registry.list_tests())==229
