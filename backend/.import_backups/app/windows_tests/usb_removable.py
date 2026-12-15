"""Read-only, bounded USB/removable-device metadata collectors for NoExiF."""
from __future__ import annotations
from typing import Any
from backend.app.windows_tests.system_inventory import _is_windows, _powershell_json, _result, _unsupported

COLLECTOR_NAME = "NoExiF Windows USB and Removable Device Forensics Test Library"
COLLECTOR_VERSION = "1.0.0"
TEST_DEFINITIONS: list[dict[str, Any]] = [
 {"test_id":f"USB-{i:03d}","name":name,"category":"USB","description":desc,"risk":"read_only","required_privileges":priv,"supported_platforms":["Windows"]}
 for i,name,desc,priv in [
 (1,"USB device history inventory","Inventory USB-related device registry metadata without exposing serial identifiers.","standard_user; some registry metadata may require elevation"),
 (2,"USBSTOR device metadata","Collect USB mass-storage device class metadata and redacted instance identifiers.","standard_user; some registry metadata may require elevation"),
 (3,"USB Plug and Play device metadata","Collect currently enumerated USB Plug and Play device metadata.","standard_user"),
 (4,"Mounted device registry metadata","Collect MountedDevices value names and value-type metadata without raw volume identifiers.","standard_user"),
 (5,"Volume GUID and filesystem metadata","Inventory current volume GUIDs, filesystem types and capacity metadata.","standard_user"),
 (6,"Drive-letter and volume mapping","Collect current logical-drive to volume mapping metadata.","standard_user"),
 (7,"USB device setup event metadata","Query bounded Kernel-PnP and DeviceSetupManager event metadata.","Relevant System/Operational channels must be readable"),
 (8,"USB recognition and connection event metadata","Query bounded Security and Plug and Play recognition events where auditing is configured.","Security log read permission; auditing/channel availability varies"),
 (9,"USB event user association metadata","Collect account/SID fields present in selected device events; do not infer physical user identity.","Relevant event channels must be readable"),
 (10,"Removable storage policy configuration","Collect read-only removable-storage policy and audit configuration metadata.","standard_user; some policy keys may require elevation"),
 (11,"USB and file activity temporal correlation","Compare bounded device and file-access event timestamps without inferring copying or causation.","Security log read permission and relevant audit events"),
 (12,"USB artefact timeline and coverage summary","Summarise available USB-related registry, volume and event sources.","standard_user; protected event channels may be restricted"),
 ]]
LIMITS = [
 "Registry device history and current Plug and Play enumeration are different sources and neither alone proves a device was physically connected at a particular time.",
 "Device instance identifiers and serial-like components are redacted in returned data. Raw serial numbers are not collected by this module.",
 "A recognised or mounted device does not prove that files were copied to it. File-copy conclusions require separate, corroborated file activity evidence.",
 "Event queries are bounded recent samples. No matching events are not proof that a device was never connected; audit policy, channel enablement, retention and permissions affect availability.",
 "Volume GUIDs, drive letters and current mappings describe the live snapshot and do not establish historical drive-letter assignments.",
]

def _run(test_id: str, command: str, timeout: int=60, extra: list[str]|None=None):
    if not _is_windows(): result=_unsupported(test_id)
    else:
        try:
            data=_powershell_json(command, timeout=timeout)
            if isinstance(data,list): data={"items":data}
            result=_result(test_id,"completed",data if isinstance(data,dict) else {"value":data},LIMITS+(extra or []))
        except Exception as exc:
            msg=str(exc)[:500]; low=msg.lower()
            status="partial" if any(x in low for x in ("access is denied","access denied","unauthorized","not authorized")) else "error"
            result=_result(test_id,status,{},LIMITS+(extra or []),msg)
    result["test"]["collector"]=COLLECTOR_NAME
    result["test"]["collector_version"]=COLLECTOR_VERSION
    return result

def _ps(script: str) -> str:
    return "$ErrorActionPreference='Stop';"+script+"|ConvertTo-Json -Depth 6 -Compress"

def _event_query(channel: str, ids: str, limit: int=150, hours: int=720) -> str:
    # channel, IDs, limits are fixed internal constants; no request input is interpolated.
    return "$ErrorActionPreference='Stop';$out=$null;try{$since=(Get-Date).ToUniversalTime().AddHours(-"+str(hours)+");$rows=@(Get-WinEvent -FilterHashtable @{LogName='"+channel+"';Id=@("+ids+");StartTime=$since.ToLocalTime()} -MaxEvents "+str(limit)+" -ErrorAction Stop | ForEach-Object {[PSCustomObject]@{TimeCreatedUtc=$_.TimeCreated.ToUniversalTime().ToString('o');EventId=$_.Id;RecordId=$_.RecordId;ProviderName=$_.ProviderName;UserSid=if($_.UserId){$_.UserId.Value}else{$null};Message=if($_.Message){$_.Message.Substring(0,[Math]::Min(500,$_.Message.Length))}else{$null}}});$out=[PSCustomObject]@{channel='"+channel+"';query_status=if($rows.Count){'events_found'}else{'no_matching_events'};returned_count=$rows.Count;limit="+str(limit)+";lookback_hours="+str(hours)+";events=$rows}}catch{if($_.Exception.Message -match 'No events were found|No events found'){$out=[PSCustomObject]@{channel='"+channel+"';query_status='no_matching_events';returned_count=0;limit="+str(limit)+";lookback_hours="+str(hours)+";events=@()}}else{throw}};$out|ConvertTo-Json -Depth 6 -Compress"

def run_usb_001():
    q=_ps("$roots=@('HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USB','HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR');$rows=@(foreach($root in $roots){if(Test-Path $root){Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {[PSCustomObject]@{RegistryRoot=$root;DeviceClass=$_.PSChildName;SubKeyCount=@(Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue).Count}}}});[PSCustomObject]@{source='USB and USBSTOR registry class keys';class_count=$rows.Count;device_classes=$rows}")
    return _run("USB-001",q,extra=["This is a class-key inventory, not a complete device-instance history."])
def run_usb_002():
    q=_ps("$root='HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR';$rows=@();if(Test-Path $root){foreach($dev in Get-ChildItem $root -ErrorAction SilentlyContinue){foreach($inst in Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue){$p=Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue;$rows += [PSCustomObject]@{DeviceClass=$dev.PSChildName;InstanceIdRedacted=$true;FriendlyName=$p.FriendlyName;Mfg=$p.Mfg;Service=$p.Service;HardwareIDCount=@($p.HardwareID).Count}}}};[PSCustomObject]@{device_count=$rows.Count;devices=$rows}")
    return _run("USB-002",q)
def run_usb_003():
    q=_ps("$rows=@(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object {$_.PNPDeviceID -like 'USB*'} | Select-Object Name,Manufacturer,Service,Status,ConfigManagerErrorCode,@{n='InstanceIdRedacted';e={$true}});[PSCustomObject]@{device_count=$rows.Count;devices=$rows}")
    return _run("USB-003",q,extra=["Current PnP enumeration may omit disconnected devices and does not provide historical connection times."])
def run_usb_004():
    q=_ps("$k=Get-Item 'HKLM:\\SYSTEM\\MountedDevices' -ErrorAction Stop;$rows=@(foreach($n in $k.GetValueNames()){[PSCustomObject]@{ValueName=if($n -match 'Volume'){ 'VolumeMapping' }elseif($n -match 'DosDevices'){ 'DriveLetterMapping' }else{'OtherMapping'};ValueKind=[string]$k.GetValueKind($n);RawDataWithheld=$true}});[PSCustomObject]@{mapping_count=$rows.Count;mappings=$rows}")
    return _run("USB-004",q,extra=["Raw binary MountedDevices data is withheld; this output is not a historical mapping reconstruction."])
def run_usb_005():
    q=_ps("$rows=@(Get-CimInstance Win32_Volume -ErrorAction Stop | Select-Object DriveLetter,Label,FileSystem,Capacity,FreeSpace,DeviceID,DriveType);[PSCustomObject]@{volume_count=$rows.Count;volumes=$rows}")
    return _run("USB-005",q,extra=["Volume DeviceID values may contain volume GUIDs; treat this output as sensitive case data."])
def run_usb_006():
    q=_ps("$rows=@(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | Select-Object DeviceID,DriveType,VolumeName,FileSystem,Size,FreeSpace);[PSCustomObject]@{logical_drive_count=$rows.Count;drives=$rows}")
    return _run("USB-006",q)
def run_usb_007(): return _run("USB-007",_event_query("System","2003,2004,2005,2006,400,410,411,420",150,720),extra=["Provider and event-ID semantics vary by Windows build; validate event XML and provider documentation before interpretation."])
def run_usb_008():
    q=_ps("$since=(Get-Date).AddDays(-30);$spec=@(@{Log='Security';Ids=@(6416)},@{Log='Microsoft-Windows-Kernel-PnP/Configuration';Ids=@(400,410,411,420)});$all=@();$status=@();foreach($s in $spec){try{$r=@(Get-WinEvent -FilterHashtable @{LogName=$s.Log;Id=$s.Ids;StartTime=$since} -MaxEvents 150 -ErrorAction Stop | Select-Object @{n='Channel';e={$s.Log}},@{n='TimeCreatedUtc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Id,RecordId,ProviderName,@{n='UserSid';e={if($_.UserId){$_.UserId.Value}else{$null}}});$all+= $r;$status += [PSCustomObject]@{channel=$s.Log;query_status='events_found';returned_count=$r.Count}}catch{if($_.Exception.Message -match 'No events were found|No events found'){$status += [PSCustomObject]@{channel=$s.Log;query_status='no_matching_events';returned_count=0}}else{$status += [PSCustomObject]@{channel=$s.Log;query_status='unavailable';error=$_.Exception.Message}}}};[PSCustomObject]@{lookback_days=30;channels=$status;events=$all;returned_count=$all.Count}")
    return _run("USB-008",q,extra=["Security Event 6416 records device recognition when the relevant audit policy is configured; it does not prove file transfer."])
def run_usb_009():
    q=_ps("$since=(Get-Date).AddDays(-30);$rows=@();foreach($spec in @(@{Log='Security';Ids=@(6416)},@{Log='Microsoft-Windows-Kernel-PnP/Configuration';Ids=@(400,410,411,420)})){try{$rows+=@(Get-WinEvent -FilterHashtable @{LogName=$spec.Log;Id=$spec.Ids;StartTime=$since} -MaxEvents 100 -ErrorAction Stop | Select-Object @{n='Channel';e={$spec.Log}},@{n='TimeCreatedUtc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Id,RecordId,@{n='SubjectUserSid';e={if($_.UserId){$_.UserId.Value}else{$null}}})}catch{if($_.Exception.Message -notmatch 'No events were found|No events found'){throw}}};[PSCustomObject]@{returned_count=$rows.Count;events=$rows;lookback_days=30}")
    return _run("USB-009",q,extra=["Event subject fields may be absent or represent a service/system context; they do not prove the physical person handling a device."])
def run_usb_010():
    q=_ps("$paths=@('HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices','HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceInstall\\Restrictions','HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR');$rows=@(foreach($p in $paths){if(Test-Path $p){$k=Get-ItemProperty $p -ErrorAction SilentlyContinue;$names=@($k.PSObject.Properties | Where-Object {$_.Name -notmatch '^PS'} | ForEach-Object {$_.Name});[PSCustomObject]@{Path=$p;Exists=$true;ValueNames=$names}}else{[PSCustomObject]@{Path=$p;Exists=$false;ValueNames=@()}}});$audit=(auditpol /get /subcategory:'Removable Storage' 2>&1 | Out-String).Trim();[PSCustomObject]@{policy_keys=$rows;removable_storage_audit_policy=$audit}")
    return _run("USB-010",q,extra=["Policy configuration describes configured controls, not proof that a particular transfer was blocked or permitted."])
def run_usb_011():
    q=_ps("$since=(Get-Date).AddDays(-30);$device=@();$files=@();try{$device=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=6416;StartTime=$since} -MaxEvents 100 -ErrorAction Stop | Select-Object @{n='TimeUtc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Id,RecordId)}catch{if($_.Exception.Message -notmatch 'No events were found|No events found'){throw}};try{$files=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4663;StartTime=$since} -MaxEvents 200 -ErrorAction Stop | Select-Object @{n='TimeUtc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Id,RecordId)}catch{if($_.Exception.Message -notmatch 'No events were found|No events found'){throw}};$pairs=@();foreach($d in $device){foreach($f in $files){$delta=[math]::Abs(([datetime]$d.TimeUtc).Subtract([datetime]$f.TimeUtc).TotalMinutes);if($delta -le 10){$pairs += [PSCustomObject]@{DeviceEventRecordId=$d.RecordId;FileAccessEventRecordId=$f.RecordId;TimeDifferenceMinutes=[math]::Round($delta,2)}}}};[PSCustomObject]@{device_event_count=$device.Count;file_access_event_count=$files.Count;temporal_pairs=$pairs;pair_count=$pairs.Count;lookback_days=30}")
    return _run("USB-011",q,extra=["Temporal proximity between device-recognition and file-access events does not establish that the file was copied to the device.","File-system access auditing and applicable SACLs must be configured for relevant 4663 records to exist."])
def run_usb_012():
    q=_ps("$roots=@('HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USB','HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR');$registryCount=0;foreach($p in $roots){if(Test-Path $p){$registryCount += @(Get-ChildItem $p -ErrorAction SilentlyContinue).Count}};$vol=@(Get-CimInstance Win32_Volume -ErrorAction SilentlyContinue | Select-Object DriveLetter,FileSystem,DriveType);$channels=@();foreach($n in @('Security','System','Microsoft-Windows-Kernel-PnP/Configuration')){try{$l=Get-WinEvent -ListLog $n -ErrorAction Stop;$channels += [PSCustomObject]@{Channel=$n;Available=$true;Enabled=$l.IsEnabled;RecordCount=$l.RecordCount}}catch{$channels += [PSCustomObject]@{Channel=$n;Available=$false;Error=$_.Exception.Message}}};[PSCustomObject]@{usb_registry_class_count=$registryCount;current_volume_count=$vol.Count;volumes=$vol;event_channels=$channels}")
    return _run("USB-012",q,extra=["Coverage summary combines current registry, volume and channel metadata; it is not a complete historical USB connection timeline."])

RUNNERS={f"USB-{i:03d}":globals()[f"run_usb_{i:03d}"] for i in range(1,13)}
