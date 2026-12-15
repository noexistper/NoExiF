"""Read-only Windows Registry artefact metadata collectors for NoExiF.

Fixed, bounded queries only. No hive exports, credential-store reads, or
registry modifications are performed.
"""
from __future__ import annotations
from typing import Any
from backend.app.windows_tests.system_inventory import _is_windows, _powershell_json, _result, _unsupported

COLLECTOR_VERSION = "1.0.0"
TEST_DEFINITIONS: list[dict[str, Any]] = [
 {"test_id":"REG-001","name":"Registry hive inventory","category":"REG","description":"Inventory core registry hive file metadata without reading hive contents.","risk":"read_only","required_privileges":"standard_user; protected hive metadata may be restricted","supported_platforms":["Windows"]},
 {"test_id":"REG-002","name":"Loaded registry hive metadata","category":"REG","description":"List loaded HKEY_USERS and selected machine hive roots.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
 {"test_id":"REG-003","name":"Windows user profile registry mapping","category":"REG","description":"Correlate local profile metadata with profile registry mapping metadata.","risk":"read_only","required_privileges":"standard_user; other users may be restricted","supported_platforms":["Windows"]},
 {"test_id":"REG-004","name":"Registry hive file timestamps and sizes","category":"REG","description":"Collect metadata for selected SYSTEM, SOFTWARE, SAM, SECURITY and user NTUSER.DAT hive files without reading contents.","risk":"read_only","required_privileges":"standard_user; protected hive metadata may be restricted","supported_platforms":["Windows"]},
 {"test_id":"REG-005","name":"Recent documents registry artefacts","category":"REG","description":"Inventory RecentDocs key and value-name metadata without exposing raw value data.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
 {"test_id":"REG-006","name":"Open and Save dialog MRU metadata","category":"REG","description":"Inventory OpenSavePidlMRU and LastVisitedPidlMRU key metadata without decoding stored paths.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
 {"test_id":"REG-007","name":"Run and RunOnce startup registry entries","category":"REG","description":"Inventory startup value names and data types while withholding command data.","risk":"read_only","required_privileges":"standard_user; machine keys may require elevation","supported_platforms":["Windows"]},
 {"test_id":"REG-008","name":"USBSTOR device registry metadata","category":"REG","description":"Inventory USBSTOR device class and instance metadata with instance identifiers redacted.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
 {"test_id":"REG-009","name":"MountedDevices registry metadata","category":"REG","description":"Inventory MountedDevices value names and data lengths without exposing binary device mappings.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
 {"test_id":"REG-010","name":"Installed software registry inventory","category":"REG","description":"Collect selected uninstall registry metadata such as display name, version and publisher.","risk":"read_only","required_privileges":"standard_user; per-user and machine coverage varies","supported_platforms":["Windows"]},
 {"test_id":"REG-011","name":"Winlogon configuration metadata","category":"REG","description":"Collect selected Winlogon configuration values relevant to logon and shell startup.","risk":"read_only","required_privileges":"standard_user; protected values may be restricted","supported_platforms":["Windows"]},
 {"test_id":"REG-012","name":"Service registry configuration metadata","category":"REG","description":"Inventory service key names and selected configuration-presence metadata without returning executable command lines.","risk":"read_only","required_privileges":"standard_user; some service keys may be restricted","supported_platforms":["Windows"]},
 {"test_id":"REG-013","name":"UserAssist execution artefact metadata","category":"REG","description":"Inventory UserAssist key and value-name metadata without decoding or asserting execution counts.","risk":"read_only","required_privileges":"standard_user; current-user hive only","supported_platforms":["Windows"]},
 {"test_id":"REG-014","name":"ShellBags registry artefact metadata","category":"REG","description":"Inventory BagMRU and Bags key structure metadata without parsing binary ShellBags records.","risk":"read_only","required_privileges":"standard_user; current-user hive only","supported_platforms":["Windows"]},
 {"test_id":"REG-015","name":"Registry artefact coverage summary","category":"REG","description":"Summarise selected registry artefact source availability without reconstructing a historical timeline.","risk":"read_only","required_privileges":"standard_user; protected source availability varies","supported_platforms":["Windows"]},
]
LIMITS = [
 "These are live registry and filesystem metadata snapshots, not forensic hive acquisition; preserve original hive files using an approved acquisition workflow for evidential examination.",
 "Registry values can be changed, deleted, redirected or affected by policy; current state does not establish historical state.",
 "Missing keys or values do not prove that the associated activity never occurred.",
]

def _run(test_id: str, command: str, extra: list[str] | None = None, timeout: int = 45) -> dict[str, Any]:
    if not _is_windows():
        result = _unsupported(test_id)
    else:
        try:
            data = _powershell_json(command, timeout=timeout)
            if isinstance(data, list): data = {"items": data}
            result = _result(test_id, "completed", data if isinstance(data, dict) else {"value": data}, LIMITS + (extra or []))
        except Exception as exc:
            msg = str(exc)[:500]; low = msg.lower()
            status = "partial" if any(x in low for x in ("access is denied", "access denied", "unauthorized", "requested registry access", "privilege")) else "error"
            result = _result(test_id, status, {}, LIMITS + (extra or ["Some registry metadata could not be collected."]), msg)
    result["test"]["collector"] = "NoExiF Windows Registry Forensics Test Library"
    result["test"]["collector_version"] = COLLECTOR_VERSION
    return result

def run_reg_001():
 q=r'''$ErrorActionPreference='Continue';$root=Join-Path $env:WINDIR 'System32\config';$names=@('SYSTEM','SOFTWARE','SAM','SECURITY','DEFAULT');$rows=@();foreach($n in $names){$p=Join-Path $root $n;if(Test-Path -LiteralPath $p){try{$i=Get-Item -LiteralPath $p -Force;$rows += [PSCustomObject]@{Hive=$n;Path=$p;Exists=$true;Length=$i.Length;LastWriteTimeUtc=$i.LastWriteTimeUtc;MetadataStatus='collected'}}catch{$rows += [PSCustomObject]@{Hive=$n;Path=$p;Exists=$true;MetadataStatus='restricted'}}}else{$rows += [PSCustomObject]@{Hive=$n;Path=$p;Exists=$false;MetadataStatus='not_present'}}};[PSCustomObject]@{hive_count=$rows.Count;hives=$rows;contents_read=$false}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-001", q, ["SAM and SECURITY hive contents are never opened or exported; only file metadata is queried."])

def run_reg_002():
 q=r'''$ErrorActionPreference='Continue';$roots=@();foreach($p in @('Registry::HKEY_USERS','Registry::HKEY_LOCAL_MACHINE')){try{$k=Get-Item -LiteralPath $p -ErrorAction Stop;$roots += [PSCustomObject]@{Root=$p;Exists=$true;SubkeyCount=@(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue).Count}}catch{$roots += [PSCustomObject]@{Root=$p;Exists=$false;Status='unavailable'}}};$users=@(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName);[PSCustomObject]@{roots=$roots;loaded_user_hive_names=$users;loaded_user_hive_count=$users.Count}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-002", q, ["HKEY_USERS entries can include service and system SIDs; they are not all interactive users."])

def run_reg_003():
 q=r'''$ErrorActionPreference='Continue';$p=@(Get-CimInstance Win32_UserProfile | Select-Object SID,LocalPath,Loaded,Special,LastUseTime,Status);$reg=@();$base='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList';foreach($s in (Get-ChildItem $base -ErrorAction SilentlyContinue)){try{$v=Get-ItemProperty $s.PSPath;$reg += [PSCustomObject]@{SID=$s.PSChildName;ProfileImagePath=$v.ProfileImagePath}}catch{}};[PSCustomObject]@{profile_count=$p.Count;profiles=$p;registry_profile_mapping_count=$reg.Count;registry_profile_mappings=$reg}|ConvertTo-Json -Depth 5 -Compress'''
 return _run("REG-003", q, ["Profile last-use metadata is approximate and does not prove who used a profile or when a specific action occurred."])

def run_reg_004():
 q=r'''$ErrorActionPreference='Continue';$paths=@((Join-Path $env:WINDIR 'System32\config\SYSTEM'),(Join-Path $env:WINDIR 'System32\config\SOFTWARE'),(Join-Path $env:WINDIR 'System32\config\SAM'),(Join-Path $env:WINDIR 'System32\config\SECURITY'),(Join-Path $env:USERPROFILE 'NTUSER.DAT'),(Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\UsrClass.dat'));$out=@();foreach($p in $paths){try{if(Test-Path -LiteralPath $p){$i=Get-Item -LiteralPath $p -Force;$out += [PSCustomObject]@{Path=$p;Exists=$true;Length=$i.Length;CreationTimeUtc=$i.CreationTimeUtc;LastWriteTimeUtc=$i.LastWriteTimeUtc}}else{$out += [PSCustomObject]@{Path=$p;Exists=$false}}}catch{$out += [PSCustomObject]@{Path=$p;Exists=$null;MetadataStatus='restricted'}}};[PSCustomObject]@{hive_file_rows=$out.Count;hive_files=$out;contents_read=$false}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-004", q, ["Hive timestamps are filesystem metadata and may not correspond to the last meaningful registry modification; transaction logs are not collected."])

def _key_inventory(test_id: str, paths: list[str], limit: int = 100):
 ps_paths=','.join("'"+x.replace("'", "''")+"'" for x in paths)
 q=f'''$ErrorActionPreference='Continue';$paths=@({ps_paths});$rows=@();foreach($p in $paths){{try{{if(Test-Path -LiteralPath $p){{$k=Get-Item -LiteralPath $p;$names=@($k.GetValueNames() | Select-Object -First {limit});$subs=@(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue | Select-Object -First {limit} -ExpandProperty PSChildName);$rows += [PSCustomObject]@{{Path=$p;Exists=$true;ValueNameCount=@($k.GetValueNames()).Count;ValueNames=$names;SubkeyCount=@(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue).Count;SubkeyNames=$subs}}}}else{{$rows += [PSCustomObject]@{{Path=$p;Exists=$false}}}}}}catch{{$rows += [PSCustomObject]@{{Path=$p;Exists=$null;Status='restricted'}}}}}};[PSCustomObject]@{{source_count=$rows.Count;sources=$rows;sample_limit={limit}}}|ConvertTo-Json -Depth 5 -Compress'''
 return _run(test_id, q, ["Only key/value names and counts are returned; binary or string value data is not decoded."])

def run_reg_005(): return _key_inventory("REG-005", [r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"])
def run_reg_006(): return _key_inventory("REG-006", [r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU", r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU"], 200)

def run_reg_007():
 q=r'''$ErrorActionPreference='Continue';$paths=@('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run');$rows=@();foreach($p in $paths){try{if(Test-Path -LiteralPath $p){$k=Get-Item -LiteralPath $p;$vals=@();foreach($n in $k.GetValueNames()){$vals += [PSCustomObject]@{ValueName=$n;ValueKind=[string]$k.GetValueKind($n)}};$rows += [PSCustomObject]@{Path=$p;Exists=$true;EntryCount=$vals.Count;Entries=$vals}}else{$rows += [PSCustomObject]@{Path=$p;Exists=$false}}}catch{$rows += [PSCustomObject]@{Path=$p;Status='restricted'}}};[PSCustomObject]@{source_count=$rows.Count;sources=$rows;command_data_returned=$false}|ConvertTo-Json -Depth 5 -Compress'''
 return _run("REG-007", q, ["Startup command data is deliberately withheld to reduce accidental disclosure of arguments or embedded secrets; names and data types alone do not establish execution."])

def run_reg_008():
 q=r'''$ErrorActionPreference='Continue';$p='HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR';$rows=@();if(Test-Path -LiteralPath $p){foreach($d in (Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue | Select-Object -First 100)){foreach($i in (Get-ChildItem -LiteralPath $d.PSPath -ErrorAction SilentlyContinue | Select-Object -First 100)){$v=Get-ItemProperty -LiteralPath $i.PSPath -ErrorAction SilentlyContinue;$rows += [PSCustomObject]@{DeviceClass=$d.PSChildName;InstanceIdRedacted=$true;InstanceIdLength=$i.PSChildName.Length;FriendlyName=$v.FriendlyName;Mfg=$v.Mfg;Service=$v.Service;DeviceDesc=$v.DeviceDesc}}}};[PSCustomObject]@{registry_path=$p;key_exists=(Test-Path -LiteralPath $p);device_instance_count=$rows.Count;devices=$rows;instance_identifiers_exposed=$false}|ConvertTo-Json -Depth 5 -Compress'''
 return _run("REG-008", q, ["USBSTOR usually represents USB mass-storage device enumeration, not every USB device class; registry presence does not prove a file was copied or identify the human user."])

def run_reg_009():
 q=r'''$ErrorActionPreference='Continue';$p='HKLM:\SYSTEM\MountedDevices';$rows=@();if(Test-Path -LiteralPath $p){$k=Get-Item -LiteralPath $p;foreach($n in $k.GetValueNames()){$v=$k.GetValue($n,$null,'DoNotExpandEnvironmentNames');$len=0;if($null -ne $v){try{$len=([System.Text.Encoding]::UTF8.GetByteCount([string]$v))}catch{try{$len=$v.Length}catch{}}};$rows += [PSCustomObject]@{ValueName=$n;DataLength=$len;DataExposed=$false}}};[PSCustomObject]@{registry_path=$p;key_exists=(Test-Path -LiteralPath $p);mapping_count=$rows.Count;mappings=$rows}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-009", q, ["MountedDevices data is not decoded; mappings can persist after device removal and do not establish current connection state."])

def run_reg_010():
 q=r'''$ErrorActionPreference='Continue';$paths=@('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*');$rows=@();foreach($p in $paths){foreach($x in (Get-ItemProperty -Path $p -ErrorAction SilentlyContinue)){$n=[string]$x.DisplayName;if(-not [string]::IsNullOrWhiteSpace($n)){$rows += [PSCustomObject]@{DisplayName=$n;DisplayVersion=$x.DisplayVersion;Publisher=$x.Publisher;InstallDate=$x.InstallDate;RegistryPath=$x.PSPath}}}};$rows=@($rows | Select-Object -First 500);[PSCustomObject]@{software_entry_count=$rows.Count;sample_limit=500;software=$rows}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-010", q, ["Uninstall keys are not a complete software inventory; portable apps, Store packages and per-user installers may use other sources. InstallDate can be absent or vendor-defined."])

def run_reg_011():
 q=r'''$ErrorActionPreference='Continue';$p='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon';$wanted=@('Shell','Userinit','AutoAdminLogon','DefaultUserName','DisableCAD','LegalNoticeCaption','LegalNoticeText');$vals=@();try{$k=Get-Item -LiteralPath $p -ErrorAction Stop;foreach($n in $wanted){if($k.GetValueNames() -contains $n){$v=$k.GetValue($n);$safe=$v;if($n -eq 'DefaultUserName'){$safe='[withheld]'};$vals += [PSCustomObject]@{Name=$n;Present=$true;Value=$safe}}else{$vals += [PSCustomObject]@{Name=$n;Present=$false}}}}catch{};[PSCustomObject]@{registry_path=$p;key_exists=(Test-Path -LiteralPath $p);values=$vals}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-011", q, ["Winlogon values are current configuration only; DefaultUserName is withheld. Shell/Userinit paths require contextual validation and do not prove execution."])

def run_reg_012():
 q=r'''$ErrorActionPreference='Continue';$p='HKLM:\SYSTEM\CurrentControlSet\Services';$rows=@();if(Test-Path -LiteralPath $p){foreach($k in (Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue | Select-Object -First 500)){$v=Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue;$rows += [PSCustomObject]@{ServiceName=$k.PSChildName;Start=$v.Start;Type=$v.Type;ObjectName=$v.ObjectName;ImagePathPresent=($null -ne $v.ImagePath);ParametersKeyPresent=(Test-Path -LiteralPath (Join-Path $k.PSPath 'Parameters'))}}};[PSCustomObject]@{service_key_count=$rows.Count;sample_limit=500;services=$rows;image_path_values_exposed=$false}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-012", q, ["Service key inventory is bounded to 500 entries; executable ImagePath strings are withheld and service registry presence does not prove a service ran."])

def run_reg_013(): return _key_inventory("REG-013", [r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"], 300)
def run_reg_014(): return _key_inventory("REG-014", [r"HKCU:\Software\Microsoft\Windows\Shell\BagMRU", r"HKCU:\Software\Microsoft\Windows\Shell\Bags"], 300)

def run_reg_015():
 q=r'''$ErrorActionPreference='Continue';$paths=@('HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR','HKLM:\SYSTEM\MountedDevices','HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs','HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist','HKCU:\Software\Microsoft\Windows\Shell\BagMRU','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall');$rows=@();foreach($p in $paths){$exists=Test-Path -LiteralPath $p;$count=0;if($exists){try{$count=@(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue).Count}catch{}};$rows += [PSCustomObject]@{Path=$p;Exists=$exists;SubkeyCount=$count}};[PSCustomObject]@{collectedAtUtc=(Get-Date).ToUniversalTime().ToString('o');sources=$rows;historical_timeline_reconstructed=$false;hive_acquired=$false}|ConvertTo-Json -Depth 4 -Compress'''
 return _run("REG-015", q, ["Coverage is limited to the listed key paths and current user hive; it is not a complete registry artefact inventory or historical timeline."])

RUNNERS = {f"REG-{i:03d}": globals()[f"run_reg_{i:03d}"] for i in range(1, 16)}
