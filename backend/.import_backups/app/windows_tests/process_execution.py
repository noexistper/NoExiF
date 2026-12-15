"""Read-only Windows process and execution-history collectors for NoExiF.

These tests collect bounded metadata only. They do not execute, terminate,
modify, or suspend processes, and do not retrieve script/command history content.
"""
from __future__ import annotations

from typing import Any

from backend.app.windows_tests.system_inventory import (
    _is_windows, _powershell_json, _result, _unsupported,
)

COLLECTOR_VERSION = "1.0.0"

TEST_DEFINITIONS: list[dict[str, Any]] = [
    {"test_id":"PROC-001","name":"Running process inventory","category":"PROC","description":"Collect a live inventory of running processes and basic identifiers.","risk":"read_only","required_privileges":"standard_user; some process paths may be unavailable","supported_platforms":["Windows"]},
    {"test_id":"PROC-002","name":"Process parent-child relationships","category":"PROC","description":"Correlate parent and child process identifiers from one live process snapshot.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"PROC-003","name":"Executable paths and command-line metadata","category":"PROC","description":"Collect process image paths and sanitised command-line metadata.","risk":"read_only","required_privileges":"standard_user; protected process metadata may be unavailable","supported_platforms":["Windows"]},
    {"test_id":"PROC-004","name":"Process ownership and security context","category":"PROC","description":"Collect process owner account metadata where Windows permits it.","risk":"read_only","required_privileges":"standard_user; some owners require elevation","supported_platforms":["Windows"]},
    {"test_id":"PROC-005","name":"Process start-time inventory","category":"PROC","description":"Collect process creation times from the live process table.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"PROC-006","name":"Services and associated processes","category":"PROC","description":"Collect Windows service state, start mode, executable command and process association.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"PROC-007","name":"PowerShell execution artefact metadata","category":"PROC","description":"Inventory PowerShell operational log availability and PSReadLine history file metadata without collecting command contents.","risk":"read_only","required_privileges":"standard_user; event-log access varies","supported_platforms":["Windows"]},
    {"test_id":"PROC-008","name":"Windows Prefetch inventory","category":"PROC","description":"Collect Prefetch file names, sizes and timestamps without parsing or modifying files.","risk":"read_only","required_privileges":"standard_user; directory access may be restricted","supported_platforms":["Windows"]},
    {"test_id":"PROC-009","name":"Amcache execution artefact metadata","category":"PROC","description":"Inspect Amcache registry hive key availability and metadata without exporting execution records.","risk":"read_only","required_privileges":"standard_user; registry access may be restricted","supported_platforms":["Windows"]},
    {"test_id":"PROC-010","name":"Shimcache AppCompatCache metadata","category":"PROC","description":"Collect AppCompatCache registry value presence, type, size and hash only.","risk":"read_only","required_privileges":"standard_user; registry access may be restricted","supported_platforms":["Windows"]},
    {"test_id":"PROC-011","name":"UserAssist execution artefact metadata","category":"PROC","description":"Collect UserAssist registry key and value counts without decoding or exposing application names.","risk":"read_only","required_privileges":"standard_user; current-user hive only","supported_platforms":["Windows"]},
    {"test_id":"PROC-012","name":"Scheduled task execution metadata","category":"PROC","description":"Collect scheduled task state, last-run time and last result metadata.","risk":"read_only","required_privileges":"standard_user; task visibility may vary","supported_platforms":["Windows"]},
    {"test_id":"PROC-013","name":"Process creation and termination event metadata","category":"PROC","description":"Query bounded Security and Sysmon process event metadata without event message/script content.","risk":"read_only","required_privileges":"Security/Sysmon log read permissions where applicable","supported_platforms":["Windows"]},
    {"test_id":"PROC-014","name":"Process triage indicators","category":"PROC","description":"Flag review indicators such as execution from user-writable paths and missing file metadata; indicators are not malware verdicts.","risk":"read_only","required_privileges":"standard_user; file metadata access varies","supported_platforms":["Windows"]},
    {"test_id":"PROC-015","name":"Execution artefact coverage and timeline summary","category":"PROC","description":"Summarise timestamps and availability across selected process and execution artefact sources.","risk":"read_only","required_privileges":"standard_user; source visibility varies","supported_platforms":["Windows"]},
]

COMMON_LIMITATIONS = [
    "Live process and service inventories describe collection-time state, not a complete historical record.",
    "Protected processes, permissions, provider availability and Windows configuration can make fields unavailable.",
    "An absent artefact or event is not proof that execution did not occur; retention, configuration and cleanup affect availability.",
]


def _run(test_id: str, command: str, limitations: list[str] | None = None, timeout: int = 45) -> dict[str, Any]:
    if not _is_windows():
        result = _unsupported(test_id)
    else:
        try:
            data = _powershell_json(command, timeout=timeout)
            if isinstance(data, list):
                data = {"items": data}
            result = _result(test_id, "completed", data if isinstance(data, dict) else {"value": data}, limitations or COMMON_LIMITATIONS)
        except Exception as exc:
            message = str(exc)[:500]
            low = message.lower()
            status = "partial" if any(term in low for term in ("access is denied", "access denied", "unauthorizedaccess", "privilege")) else "error"
            result = _result(test_id, status, {}, limitations or COMMON_LIMITATIONS, message)
    result["test"]["collector"] = "NoExiF Windows Process and Execution Test Library"
    result["test"]["collector_version"] = COLLECTOR_VERSION
    return result


def run_proc_001():
    q = r'''$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,SessionId,CreationDate); [PSCustomObject]@{process_count=$p.Count;processes=$p}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-001", q, COMMON_LIMITATIONS)


def run_proc_002():
    q = r'''$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CreationDate); $ids=@{}; foreach($x in $p){$ids[[string]$x.ProcessId]=$true}; $r=@(foreach($x in $p){[PSCustomObject]@{ProcessId=$x.ProcessId;ProcessName=$x.Name;ParentProcessId=$x.ParentProcessId;ParentPresentInSnapshot=$ids.ContainsKey([string]$x.ParentProcessId)}}); [PSCustomObject]@{process_count=$p.Count;relationship_count=$r.Count;relationships=$r}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-002", q, COMMON_LIMITATIONS)


def run_proc_003():
    q = r'''$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,@{n='CommandLineSanitised';e={ $c=[string]$_.CommandLine; $c=[regex]::Replace($c,'(?i)(password|passwd|pwd|token|secret|api[_-]?key)(\s*[:=]\s*|\s+)("[^"]*"|\S+)','$1$2[REDACTED]'); $c=[regex]::Replace($c,'(?i)(--password|--token|--secret|--api-key)(=|\s+)("[^"]*"|\S+)','$1$2[REDACTED]'); $c }}); [PSCustomObject]@{process_count=$p.Count;processes=$p;command_line_redaction_applied=$true}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-003", q, COMMON_LIMITATIONS + ["Command lines can contain sensitive data; common secret-like parameters are redacted, but redaction is heuristic and not guaranteed to identify every secret."])


def run_proc_004():
    q = r'''$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process); $r=@(foreach($x in $p){$o=$null;$d=$null;$s='resolved';try{$z=Invoke-CimMethod -InputObject $x -MethodName GetOwner -ErrorAction Stop;if($z.ReturnValue -eq 0){$o=$z.User;$d=$z.Domain}else{$s='owner_unavailable'}}catch{$s='owner_unavailable'};[PSCustomObject]@{ProcessId=$x.ProcessId;Name=$x.Name;Owner=$o;Domain=$d;OwnerStatus=$s}}); [PSCustomObject]@{process_count=$p.Count;owner_rows=$r.Count;process_owners=$r}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-004", q, COMMON_LIMITATIONS + ["Owner resolution can fail for protected or terminating processes; unresolved owners are not inferred."], timeout=90)


def run_proc_005():
    q = r'''$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CreationDate); [PSCustomObject]@{process_count=$p.Count;process_start_times=$p}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-005", q, COMMON_LIMITATIONS + ["CreationDate is a live provider field and may be unavailable for some processes."])


def run_proc_006():
    q = r'''$ErrorActionPreference='Stop'; $s=@(Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,StartName,ProcessId,PathName); [PSCustomObject]@{service_count=$s.Count;services=$s}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-006", q, COMMON_LIMITATIONS + ["Service PathName may contain configuration arguments; review before sharing externally."])


def run_proc_007():
    q = r'''$ErrorActionPreference='Continue'; $logs=@(Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' -ErrorAction SilentlyContinue | Select-Object LogName,IsEnabled,RecordCount,LastWriteTime); $paths=@(); $base=Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine'; if(Test-Path -LiteralPath $base){$paths=@(Get-ChildItem -LiteralPath $base -File -ErrorAction SilentlyContinue | Select-Object Name,Length,CreationTimeUtc,LastWriteTimeUtc)}; [PSCustomObject]@{operational_logs=$logs;history_directory_exists=(Test-Path -LiteralPath $base);history_file_metadata=$paths;history_file_contents_collected=$false}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-007", q, COMMON_LIMITATIONS + ["PowerShell history file contents and script-block text are deliberately not collected; log metadata alone does not establish what commands were executed."])


def run_proc_008():
    q = r'''$ErrorActionPreference='Stop'; $path=Join-Path $env:WINDIR 'Prefetch'; $f=@(); if(Test-Path -LiteralPath $path){$f=@(Get-ChildItem -LiteralPath $path -Filter '*.pf' -File -ErrorAction Stop | Select-Object Name,Length,CreationTimeUtc,LastWriteTimeUtc)}; [PSCustomObject]@{prefetch_directory=$path;directory_exists=(Test-Path -LiteralPath $path);prefetch_file_count=$f.Count;files=$f}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-008", q, COMMON_LIMITATIONS + ["Prefetch availability and retention depend on Windows configuration; filenames and timestamps are not a complete execution history."])


def run_proc_009():
    q = r'''$ErrorActionPreference='Stop'; $paths=@('HKLM:\AMCACHE\Root\InventoryApplication','HKLM:\AMCACHE\Root\InventoryApplicationFile','HKLM:\AMCACHE\Root\File'); $r=@(foreach($p in $paths){$exists=Test-Path -LiteralPath $p;$count=$null;if($exists){try{$count=@(Get-ChildItem -LiteralPath $p -ErrorAction Stop).Count}catch{$count=$null}};[PSCustomObject]@{RegistryPath=$p;Exists=$exists;SubkeyCount=$count}}); [PSCustomObject]@{amcache_paths=$r;record_contents_collected=$false}|ConvertTo-Json -Depth 4 -Compress'''
    return _run("PROC-009", q, COMMON_LIMITATIONS + ["This test checks selected registry path availability and subkey counts only; it does not parse Amcache records or prove an application executed."])


def run_proc_010():
    q = r'''$ErrorActionPreference='Stop'; $p='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache'; $v=Get-ItemProperty -LiteralPath $p -Name AppCompatCache -ErrorAction SilentlyContinue; $b=$null;if($null -ne $v -and $null -ne $v.AppCompatCache){$b=[byte[]]$v.AppCompatCache};$h=$null;if($b){$sha=[System.Security.Cryptography.SHA256]::Create();try{$h=([BitConverter]::ToString($sha.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}};[PSCustomObject]@{registry_path=$p;value_present=($null -ne $b);value_type='REG_BINARY';byte_length=$(if($b){$b.Length}else{0});sha256=$h;raw_value_collected=$false}|ConvertTo-Json -Depth 4 -Compress'''
    return _run("PROC-010", q, COMMON_LIMITATIONS + ["AppCompatCache data is not decoded; a present cache is not a definitive per-file execution proof."])


def run_proc_011():
    q = r'''$ErrorActionPreference='Continue'; $base='HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'; $r=@();if(Test-Path -LiteralPath $base){foreach($g in Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue){$n=0;try{$n=@(Get-ChildItem -LiteralPath ($g.PSPath+'\Count') -ErrorAction Stop).Count}catch{};$r += [PSCustomObject]@{GuidKey=$g.PSChildName;CountSubkeyValues=$n}}};[PSCustomObject]@{userassist_key_exists=(Test-Path -LiteralPath $base);guid_key_count=$r.Count;keys=$r;application_names_decoded=$false}|ConvertTo-Json -Depth 4 -Compress'''
    return _run("PROC-011", q, COMMON_LIMITATIONS + ["Only the current user's UserAssist key structure and counts are collected; value names are not decoded and do not constitute a complete execution history."])


def run_proc_012():
    q = r'''$ErrorActionPreference='Stop'; $t=@(Get-ScheduledTask | ForEach-Object {$i=$null;try{$i=Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction Stop}catch{};[PSCustomObject]@{TaskName=$_.TaskName;TaskPath=$_.TaskPath;State=[string]$_.State;Author=$_.Author;LastRunTime=$(if($i){$i.LastRunTime}else{$null});LastTaskResult=$(if($i){$i.LastTaskResult}else{$null});NextRunTime=$(if($i){$i.NextRunTime}else{$null})}});[PSCustomObject]@{task_count=$t.Count;tasks=$t}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-012", q, COMMON_LIMITATIONS + ["Last-run metadata is supplied by Task Scheduler and may not preserve every historical execution."])


def run_proc_013():
    q = r'''$ErrorActionPreference='Continue'; $spec=@(@{Log='Security';Ids=@(4688,4689)},@{Log='Microsoft-Windows-Sysmon/Operational';Ids=@(1,5)});$out=@();foreach($s in $spec){$meta=Get-WinEvent -ListLog $s.Log -ErrorAction SilentlyContinue;if($null -eq $meta){$out += [PSCustomObject]@{LogName=$s.Log;log_available=$false;is_enabled=$false;query_status='log_unavailable';returned_count=0;events=@()};continue};$ev=@();$status='events_found';try{$ev=@(Get-WinEvent -FilterHashtable @{LogName=$s.Log;Id=$s.Ids;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 200 -ErrorAction Stop | Select-Object Id,RecordId,TimeCreated,ProviderName,MachineName);if($ev.Count -eq 0){$status='no_matching_events'}}catch{if($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*' -or $_.Exception.Message -match 'No events were found'){$status='no_matching_events'}elseif($_.Exception.Message -match 'access is denied|unauthorized'){ $status='access_denied'}else{$status='query_error'}};$out += [PSCustomObject]@{LogName=$s.Log;log_available=$true;is_enabled=$meta.IsEnabled;record_count=$meta.RecordCount;query_status=$status;returned_count=$ev.Count;limit_per_log=200;events=$ev}};[PSCustomObject]@{window_days=30;logs=$out}|ConvertTo-Json -Depth 6 -Compress'''
    return _run("PROC-013", q, COMMON_LIMITATIONS + ["Only event metadata is collected; event message and command/script content are omitted.","Security auditing and Sysmon installation/configuration determine which events exist."], timeout=60)


def run_proc_014():
    q = r'''$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process | Where-Object {$_.ExecutablePath} | ForEach-Object {$path=[string]$_.ExecutablePath;$reasons=@();if($path -match '(?i)\\Users\\[^\\]+\\(AppData|Downloads|Desktop|Temp)\\'){$reasons+='image_in_user_writable_location'};if($path -match '(?i)\\Windows\\Temp\\|\\Users\\Public\\'){$reasons+='image_in_shared_or_temp_location'};$sig=$null;$sigStatus='not_checked';try{$s=Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop;$sigStatus=[string]$s.Status}catch{$sigStatus='unavailable'};[PSCustomObject]@{ProcessId=$_.ProcessId;Name=$_.Name;ExecutablePath=$path;ReviewIndicators=$reasons;SignatureStatus=$sigStatus;RequiresAnalystReview=($reasons.Count -gt 0 -or $sigStatus -in @('NotSigned','HashMismatch','NotTrusted'))}});[PSCustomObject]@{processes_reviewed=$p.Count;indicator_count=@($p|Where-Object {$_.RequiresAnalystReview}).Count;processes=$p}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-014", q, COMMON_LIMITATIONS + ["These are triage indicators only; unsigned or user-writable-path execution is not by itself proof of malware or malicious intent.","Authenticode status may be unavailable and signature validity does not prove software is safe."], timeout=90)


def run_proc_015():
    q = r'''$ErrorActionPreference='Continue'; $now=(Get-Date).ToUniversalTime().ToString('o');$p=@(Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CreationDate);$pf=Join-Path $env:WINDIR 'Prefetch';$pfCount=0;$pfLatest=$null;if(Test-Path -LiteralPath $pf){$f=@(Get-ChildItem -LiteralPath $pf -Filter '*.pf' -File -ErrorAction SilentlyContinue);$pfCount=$f.Count;if($f.Count){$pfLatest=($f|Sort-Object LastWriteTimeUtc -Descending|Select-Object -First 1).LastWriteTimeUtc}};$am=Test-Path 'HKLM:\AMCACHE\Root';$ua=Test-Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist';[PSCustomObject]@{collected_at_utc=$now;live_process_count=$p.Count;live_processes=$p;prefetch_directory_exists=(Test-Path -LiteralPath $pf);prefetch_file_count=$pfCount;latest_prefetch_write_utc=$pfLatest;amcache_root_present=$am;userassist_current_user_present=$ua;historical_execution_timeline_reconstructed=$false}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("PROC-015", q, COMMON_LIMITATIONS + ["This is a source-coverage snapshot, not a fully correlated historical timeline; timestamps from different artefacts require validation and time-zone handling."])


RUNNERS = {
    "PROC-001":run_proc_001,"PROC-002":run_proc_002,"PROC-003":run_proc_003,
    "PROC-004":run_proc_004,"PROC-005":run_proc_005,"PROC-006":run_proc_006,
    "PROC-007":run_proc_007,"PROC-008":run_proc_008,"PROC-009":run_proc_009,
    "PROC-010":run_proc_010,"PROC-011":run_proc_011,"PROC-012":run_proc_012,
    "PROC-013":run_proc_013,"PROC-014":run_proc_014,"PROC-015":run_proc_015,
}
