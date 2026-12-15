"""Read-only, bounded Windows Event Log metadata collectors for NoExiF."""
from __future__ import annotations
from typing import Any
from backend.app.windows_tests.system_inventory import _is_windows, _powershell_json, _result, _unsupported

COLLECTOR_VERSION = "1.0.0"
COLLECTOR_NAME = "NoExiF Windows Event Log Forensics Test Library"
TEST_DEFINITIONS: list[dict[str, Any]] = [
 {"test_id":f"EVT-{i:03d}","name":name,"category":"EVT","description":desc,"risk":"read_only","required_privileges":priv,"supported_platforms":["Windows"]}
 for i,name,desc,priv in [
 (1,"Windows event log inventory","Inventory available Windows event channels and basic record metadata.","standard_user; protected channels may be restricted"),
 (2,"Security event log metadata","Collect Security channel configuration and record-range metadata.","Security log read permission or administrator"),
 (3,"System event log metadata","Collect System channel configuration and record-range metadata.","standard_user"),
 (4,"Application event log metadata","Collect Application channel configuration and record-range metadata.","standard_user"),
 (5,"Logon and authentication event metadata","Query bounded recent logon, logoff and credential-validation event IDs.","Security log read permission"),
 (6,"Account and privilege change events","Query selected account, group membership and special-privilege event IDs.","Security log read permission"),
 (7,"Process creation and termination events","Query process creation and termination audit events where configured.","Security log read permission; process auditing must be configured"),
 (8,"Service installation events","Query selected System and Security service-installation event IDs.","System and Security log read permissions"),
 (9,"Scheduled task change events","Query selected task creation, update and deletion audit events.","Security log read permission; task auditing must be configured"),
 (10,"PowerShell operational event metadata","Query bounded PowerShell Operational script-block and module logging event metadata.","PowerShell Operational channel read permission"),
 (11,"Microsoft Defender detection event metadata","Query selected Defender Operational detection and configuration event metadata.","Defender Operational channel read permission"),
 (12,"Windows Firewall event metadata","Query selected Windows Firewall Operational events.","Firewall Operational channel read permission; logging varies by policy"),
 (13,"Remote Desktop connection event metadata","Query selected Remote Desktop Services authentication and session events.","Terminal Services channel read permission"),
 (14,"Windows Update operational event metadata","Query bounded Windows Update Client Operational events.","Windows Update Operational channel read permission"),
 (15,"Event log clearing and retention events","Query selected Security and System log-clear events and channel metadata.","Security and System log read permissions"),
 (16,"Critical and error event analysis","Collect bounded recent critical and error records from System and Application channels.","standard_user"),
 (17,"Event ID frequency analysis","Summarise event ID frequencies from a bounded sample of selected channels.","Security, System and Application log read permissions"),
 (18,"Time-window event filtering","Query selected event records within a fixed recent 24-hour window.","Security log read permission"),
 (19,"Cross-log event correlation metadata","Compare bounded event samples using UTC time buckets without inferring causation.","Relevant event channel read permissions"),
 (20,"Event timeline and source coverage summary","Summarise channel availability, sampled record counts and timestamp ranges.","Relevant event channel read permissions"),
 ]]
LIMITS = [
 "Queries are bounded recent samples, not complete EVTX acquisition. Preserve original EVTX files through an approved forensic acquisition workflow when evidential completeness is required.",
 "A completed query with zero matching records means only that no matching records were returned within the queried channel, time window and permissions; it does not prove the activity never occurred.",
 "Audit policy, channel enablement, retention, log rollover, permissions and Windows version affect availability. Missing events are not proof of absence.",
 "Returned event data is a live snapshot. Corroborate event record IDs, timestamps and rendered messages against original EVTX records and other evidence.",
]
SPECS = {
 "EVT-005":("Security","4624,4625,4634,4647,4776",250),
 "EVT-006":("Security","4672,4720,4722,4725,4726,4732,4733,4728,4729",250),
 "EVT-007":("Security","4688,4689",250),
 "EVT-008":("System","7045",150),
 "EVT-009":("Security","4698,4699,4700,4701,4702",150),
 "EVT-010":("Microsoft-Windows-PowerShell/Operational","4103,4104",200),
 "EVT-011":("Microsoft-Windows-Windows Defender/Operational","1116,1117,5001,5007",150),
 "EVT-012":("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall","2004,2005,2006,2007",150),
 "EVT-013":("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational","21,22,23,24,25,39,40",200),
 "EVT-014":("Microsoft-Windows-WindowsUpdateClient/Operational","19,20,21,31,43,44",200),
 "EVT-015":("Security","1102",100),
 "EVT-018":("Security","4624,4625,4688,4720,4726,1102",250),
}

def _query_script(channel: str, ids: str, limit: int, hours: int=168) -> str:
    # Values are internal constants only; no user-supplied input enters this command.
    return ("$ErrorActionPreference='Stop';$channel='"+channel+"';$ids=@("+ids+");$since=(Get-Date).ToUniversalTime().AddHours(-"+str(hours)+");" 
      +"try{$rows=@(Get-WinEvent -FilterHashtable @{LogName=$channel;Id=$ids;StartTime=$since.ToLocalTime()} -MaxEvents "+str(limit)+" -ErrorAction Stop | ForEach-Object {[PSCustomObject]@{TimeCreatedUtc=$_.TimeCreated.ToUniversalTime().ToString('o');Id=$_.Id;RecordId=$_.RecordId;Level=$_.Level;ProviderName=$_.ProviderName;MachineName=$_.MachineName;UserId=if($_.UserId){$_.UserId.Value}else{$null};Message=if($_.Message){$_.Message.Substring(0,[Math]::Min(1200,$_.Message.Length))}else{$null}}});" 
      +"[PSCustomObject]@{channel=$channel;query_status=if($rows.Count){'events_found'}else{'no_matching_events'};returned_count=$rows.Count;limit="+str(limit)+";time_window_hours="+str(hours)+";events=$rows}|ConvertTo-Json -Depth 5 -Compress}" 
      +"catch{if($_.Exception.Message -match 'No events were found|No events found'){[PSCustomObject]@{channel=$channel;query_status='no_matching_events';returned_count=0;limit="+str(limit)+";time_window_hours="+str(hours)+";events=@()}|ConvertTo-Json -Depth 4 -Compress}else{throw}}")

def _run(test_id: str, command: str, timeout: int=60, extra: list[str]|None=None):
    if not _is_windows(): result=_unsupported(test_id)
    else:
        try:
            data=_powershell_json(command,timeout=timeout)
            if isinstance(data,list): data={"items":data}
            result=_result(test_id,"completed",data if isinstance(data,dict) else {"value":data},LIMITS+(extra or []))
        except Exception as exc:
            msg=str(exc)[:500]; low=msg.lower()
            status="partial" if any(x in low for x in ("access is denied","access denied","unauthorized","not authorized")) else "error"
            result=_result(test_id,status,{},LIMITS+(extra or ["The channel could not be queried; no absence inference is permitted."]),msg)
    result["test"]["collector"]=COLLECTOR_NAME
    result["test"]["collector_version"]=COLLECTOR_VERSION
    return result

def _log_metadata(test_id, channels):
    names=",".join("'"+x.replace("'","''")+"'" for x in channels)
    q="$ErrorActionPreference='Stop';$names=@("+names+");$rows=@(foreach($n in $names){try{$l=Get-WinEvent -ListLog $n -ErrorAction Stop;[PSCustomObject]@{LogName=$l.LogName;IsEnabled=$l.IsEnabled;RecordCount=$l.RecordCount;FileSize=$l.FileSize;MaximumSizeInBytes=$l.MaximumSizeInBytes;LogMode=$l.LogMode;LastWriteTime=$l.LastWriteTime}}catch{[PSCustomObject]@{LogName=$n;Status='unavailable';Error=$_.Exception.Message}}});[PSCustomObject]@{channel_count=$rows.Count;channels=$rows}|ConvertTo-Json -Depth 4 -Compress"
    return _run(test_id,q,extra=["Channel metadata is not acquisition or hashing of the underlying EVTX file."])

def _spec(test_id,hours=168):
    channel,ids,limit=SPECS[test_id]
    return _run(test_id,_query_script(channel,ids,limit,hours),extra=[f"Selected event IDs: {ids}; lookback {hours} hours; maximum {limit} records."])

def run_evt_001(): return _log_metadata("EVT-001",["Security","System","Application","Setup","Microsoft-Windows-PowerShell/Operational","Microsoft-Windows-Windows Defender/Operational","Microsoft-Windows-WindowsUpdateClient/Operational"])
def run_evt_002(): return _log_metadata("EVT-002",["Security"])
def run_evt_003(): return _log_metadata("EVT-003",["System"])
def run_evt_004(): return _log_metadata("EVT-004",["Application"])
def run_evt_005(): return _spec("EVT-005")
def run_evt_006(): return _spec("EVT-006")
def run_evt_007(): return _spec("EVT-007")
def run_evt_008():
    r=_spec("EVT-008")
    try: r["data"]["security_service_install_events"]=_powershell_json(_query_script("Security","4697",100),timeout=60)
    except Exception as exc: r["data"]["security_service_install_query_error"]=str(exc)[:300]
    return r
def run_evt_009(): return _spec("EVT-009")
def run_evt_010(): return _spec("EVT-010")
def run_evt_011(): return _spec("EVT-011")
def run_evt_012(): return _spec("EVT-012")
def run_evt_013(): return _spec("EVT-013")
def run_evt_014(): return _spec("EVT-014")
def run_evt_015():
    r=_spec("EVT-015")
    try: r["data"]["system_log_clear_events"]=_powershell_json(_query_script("System","104",100),timeout=60)
    except Exception as exc: r["data"]["system_log_clear_query_error"]=str(exc)[:300]
    return r
def run_evt_016():
    q="$ErrorActionPreference='Stop';$since=(Get-Date).AddDays(-7);$rows=@();foreach($n in @('System','Application')){try{$rows+=@(Get-WinEvent -FilterHashtable @{LogName=$n;Level=1,2;StartTime=$since} -MaxEvents 150 -ErrorAction Stop | Select-Object @{n='Channel';e={$n}},@{n='TimeCreatedUtc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Id,RecordId,Level,ProviderName,Message)}catch{if($_.Exception.Message -notmatch 'No events were found|No events found'){throw}}};[PSCustomObject]@{query_status=if($rows.Count){'events_found'}else{'no_matching_events'};returned_count=$rows.Count;time_window_days=7;events=$rows}|ConvertTo-Json -Depth 5 -Compress"
    return _run("EVT-016",q)
def run_evt_017():
    q="$ErrorActionPreference='Stop';$since=(Get-Date).AddDays(-7);$rows=@();foreach($n in @('Security','System','Application')){try{$rows+=@(Get-WinEvent -FilterHashtable @{LogName=$n;StartTime=$since} -MaxEvents 300 -ErrorAction Stop | Select-Object @{n='Channel';e={$n}},Id)}catch{if($_.Exception.Message -notmatch 'No events were found|No events found'){throw}}};$freq=@($rows|Group-Object Channel,Id|Sort-Object Count -Descending|Select-Object -First 100 @{n='Key';e={$_.Name}},Count);[PSCustomObject]@{sampled_count=$rows.Count;frequency=$freq;per_channel_limit=300;time_window_days=7}|ConvertTo-Json -Depth 4 -Compress"
    return _run("EVT-017",q,extra=["Frequency counts describe only the bounded sample, not total channel activity."])
def run_evt_018(): return _spec("EVT-018",24)
def run_evt_019():
    q="$ErrorActionPreference='Stop';$since=(Get-Date).AddDays(-1);$rows=@();foreach($n in @('Security','System','Application')){try{$rows+=@(Get-WinEvent -FilterHashtable @{LogName=$n;StartTime=$since} -MaxEvents 100 -ErrorAction Stop | Select-Object @{n='Channel';e={$n}},@{n='TimeCreatedUtc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Id,RecordId,ProviderName)}catch{if($_.Exception.Message -notmatch 'No events were found|No events found'){throw}}};$b=@($rows|ForEach-Object {[PSCustomObject]@{BucketUtc=([datetime]$_.TimeCreatedUtc).ToString('yyyy-MM-ddTHH:mm');Channel=$_.Channel;EventId=$_.Id}}|Group-Object BucketUtc|Where-Object {$_.Count -gt 1}|Select-Object Name,Count);[PSCustomObject]@{sampled_count=$rows.Count;time_window_hours=24;per_channel_limit=100;shared_minute_buckets=$b;events=$rows}|ConvertTo-Json -Depth 5 -Compress"
    return _run("EVT-019",q,extra=["Shared time buckets indicate temporal proximity only; they do not establish causation or a common actor."])
def run_evt_020():
    q="$ErrorActionPreference='Continue';$names=@('Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-WindowsUpdateClient/Operational');$rows=@(foreach($n in $names){try{$l=Get-WinEvent -ListLog $n -ErrorAction Stop;$first=Get-WinEvent -LogName $n -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue;$last=Get-WinEvent -LogName $n -MaxEvents 1 -ErrorAction SilentlyContinue;[PSCustomObject]@{Channel=$n;Available=$true;Enabled=$l.IsEnabled;RecordCount=$l.RecordCount;OldestEventUtc=if($first){$first.TimeCreated.ToUniversalTime().ToString('o')}else{$null};NewestEventUtc=if($last){$last.TimeCreated.ToUniversalTime().ToString('o')}else{$null}}}catch{[PSCustomObject]@{Channel=$n;Available=$false;Error=$_.Exception.Message}}});[PSCustomObject]@{channel_count=$rows.Count;channels=$rows}|ConvertTo-Json -Depth 4 -Compress"
    return _run("EVT-020",q,extra=["Channel endpoint timestamps do not prove complete retention or absence of gaps."])

RUNNERS={f"EVT-{i:03d}":globals()[f"run_evt_{i:03d}"] for i in range(1,21)}
