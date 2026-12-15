from pathlib import Path
from backend.app.windows_tests import system_inventory as registry
from backend.app.windows_tests import event_log_forensics as evt

def test_event_category_contains_twenty_unique_tests():
 items=[x for x in registry.list_tests() if x["category"]=="EVT"]
 assert len(items)==20
 assert [x["test_id"] for x in items]==[f"EVT-{i:03d}" for i in range(1,21)]
 assert len({x["test_id"] for x in registry.list_tests()})==len(registry.list_tests())

def test_every_event_test_has_allowlisted_read_only_runner():
 for item in evt.TEST_DEFINITIONS:
  assert item["test_id"] in evt.RUNNERS and item["risk"]=="read_only"

def test_no_matching_events_are_completed_query_results(monkeypatch):
 monkeypatch.setattr(evt,"_is_windows",lambda:True)
 monkeypatch.setattr(evt,"_powershell_json",lambda command,timeout=60:{"query_status":"no_matching_events","returned_count":0,"events":[]})
 result=evt.run_evt_005()
 assert result["collection"]["status"]=="completed" and result["data"]["query_status"]=="no_matching_events"

def test_access_denied_is_partial(monkeypatch):
 monkeypatch.setattr(evt,"_is_windows",lambda:True)
 def denied(*a,**k): raise RuntimeError("Access is denied")
 monkeypatch.setattr(evt,"_powershell_json",denied)
 assert evt.run_evt_002()["collection"]["status"]=="partial"

def test_non_windows_is_unsupported(monkeypatch):
 monkeypatch.setattr(evt,"_is_windows",lambda:False)
 assert evt.run_evt_001()["collection"]["status"]=="unsupported_platform"

def test_fixed_bounded_specs():
 for test_id,(channel,ids,limit) in evt.SPECS.items():
  cmd=evt._query_script(channel,ids,limit)
  assert "Get-WinEvent -FilterHashtable" in cmd and f"-MaxEvents {limit}" in cmd and "StartTime" in cmd

def test_existing_categories_preserved():
 assert {x["category"] for x in registry.list_tests()}=={"SYS","ACC","PROC","FILE","REG","EVT","USB","NET","PER","MAL","WEB","COM","MEM","SVC","SEC","TL","EVD"}
 assert len(registry.list_tests())==229

def test_no_log_clear_or_export_commands():
 src=Path(evt.__file__).read_text()
 assert "Clear-EventLog" not in src and "Export-Clixml" not in src and "wevtutil cl" not in src.lower()
