"""Read-only, bounded Windows filesystem and file-activity collectors for NoExiF.

Collectors query metadata and selected event records only. They do not alter,
restore, delete, move, or open files for content inspection. File hashing is
limited to a small, explicitly bounded sample and reads file bytes to compute
SHA-256; it is never recursive across an entire volume.
"""
from __future__ import annotations

from typing import Any
from backend.app.windows_tests.system_inventory import _is_windows, _powershell_json, _result, _unsupported

COLLECTOR_VERSION = "1.0.0"

TEST_DEFINITIONS: list[dict[str, Any]] = [
    {"test_id":"FILE-001","name":"Top-level filesystem inventory","category":"FILE","description":"Inventory fixed-volume roots and bounded top-level directory metadata.","risk":"read_only","required_privileges":"standard_user; access to protected paths varies","supported_platforms":["Windows"]},
    {"test_id":"FILE-002","name":"File metadata and attributes","category":"FILE","description":"Collect metadata for a bounded sample of files under common user profile locations.","risk":"read_only","required_privileges":"standard_user; inaccessible files are omitted and counted","supported_platforms":["Windows"]},
    {"test_id":"FILE-003","name":"File timestamp metadata","category":"FILE","description":"Collect creation, modification and access timestamps for a bounded file sample.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"FILE-004","name":"Alternate data stream inventory","category":"FILE","description":"Check a bounded sample of files for named NTFS alternate data streams.","risk":"read_only","required_privileges":"standard_user; NTFS and access required","supported_platforms":["Windows"]},
    {"test_id":"FILE-005","name":"Recycle Bin metadata","category":"FILE","description":"Inventory metadata for items in accessible per-volume Recycle Bin directories.","risk":"read_only","required_privileges":"standard_user; protected directories may require elevation","supported_platforms":["Windows"]},
    {"test_id":"FILE-006","name":"Deleted-file artefact metadata","category":"FILE","description":"Collect bounded metadata from accessible Recycle Bin item and companion metadata files.","risk":"read_only","required_privileges":"standard_user; protected directories may require elevation","supported_platforms":["Windows"]},
    {"test_id":"FILE-007","name":"USN Journal configuration and range metadata","category":"FILE","description":"Query NTFS USN journal existence and size/range metadata without dumping journal records.","risk":"read_only","required_privileges":"standard_user; fsutil query permissions vary","supported_platforms":["Windows"]},
    {"test_id":"FILE-008","name":"MFT and NTFS volume metadata","category":"FILE","description":"Collect filesystem type and volume metadata relevant to MFT-based examination.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"FILE-009","name":"File access event metadata","category":"FILE","description":"Query bounded Security event 4663 metadata for audited object access.","risk":"read_only","required_privileges":"Security log read permission; File System auditing and SACLs affect coverage","supported_platforms":["Windows"]},
    {"test_id":"FILE-010","name":"File creation event metadata","category":"FILE","description":"Query bounded Security event 4663 records whose access mask indicates file creation/write activity.","risk":"read_only","required_privileges":"Security log read permission; applicable SACL auditing required","supported_platforms":["Windows"]},
    {"test_id":"FILE-011","name":"File modification event metadata","category":"FILE","description":"Query bounded Security event 4663 records whose access mask indicates write or append access.","risk":"read_only","required_privileges":"Security log read permission; applicable SACL auditing required","supported_platforms":["Windows"]},
    {"test_id":"FILE-012","name":"File deletion event metadata","category":"FILE","description":"Query bounded Security event 4660 and 4663 metadata related to audited deletion activity.","risk":"read_only","required_privileges":"Security log read permission; applicable SACL auditing required","supported_platforms":["Windows"]},
    {"test_id":"FILE-013","name":"Bounded file SHA-256 sampling","category":"FILE","description":"Compute SHA-256 for up to 50 files in the current user's Documents and Desktop folders.","risk":"read_only","required_privileges":"standard_user; file read access required","supported_platforms":["Windows"]},
    {"test_id":"FILE-014","name":"Duplicate file candidate metadata","category":"FILE","description":"Identify same-size filename candidates in a bounded recent-file sample without asserting byte identity.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"FILE-015","name":"File and directory permissions metadata","category":"FILE","description":"Collect owner and access-control metadata for a bounded set of common user directories.","risk":"read_only","required_privileges":"standard_user; protected ACLs may be unavailable","supported_platforms":["Windows"]},
    {"test_id":"FILE-016","name":"File ownership metadata","category":"FILE","description":"Collect filesystem owner metadata for a bounded sample of user files.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"FILE-017","name":"Recent files metadata","category":"FILE","description":"Inventory metadata for files in the current user's Recent items folder.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"FILE-018","name":"LNK shortcut metadata","category":"FILE","description":"Inventory Windows shortcut files and selected shortcut target metadata in the current user's profile.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"FILE-019","name":"Jump List artefact metadata","category":"FILE","description":"Inventory Automatic and Custom Destinations Jump List file metadata without parsing application usage records.","risk":"read_only","required_privileges":"standard_user","supported_platforms":["Windows"]},
    {"test_id":"FILE-020","name":"Filesystem timeline and source coverage summary","category":"FILE","description":"Summarise bounded timestamp and artefact-source coverage without claiming a complete historical timeline.","risk":"read_only","required_privileges":"standard_user; source availability varies","supported_platforms":["Windows"]},
]

LIMITS = [
    "Collectors are bounded metadata snapshots; they do not acquire a forensic disk image or preserve a complete volume state.",
    "Access controls, filesystem type, Windows configuration, retention and collection timing affect artefact availability.",
    "An absent file, event or artefact is not proof that the activity did not occur.",
]


def _run(test_id: str, command: str, limitations: list[str] | None = None, timeout: int = 60) -> dict[str, Any]:
    if not _is_windows():
        result = _unsupported(test_id)
    else:
        try:
            data = _powershell_json(command, timeout=timeout)
            if isinstance(data, list):
                data = {"items": data}
            result = _result(test_id, "completed", data if isinstance(data, dict) else {"value": data}, limitations or LIMITS)
        except Exception as exc:
            msg = str(exc)[:500]
            low = msg.lower()
            status = "partial" if any(x in low for x in ("access is denied", "access denied", "unauthorizedaccess", "privilege")) else "error"
            result = _result(test_id, status, {}, limitations or LIMITS, msg)
    result["test"]["collector"] = "NoExiF Windows Filesystem and File Activity Test Library"
    result["test"]["collector_version"] = COLLECTOR_VERSION
    return result


def run_file_001():
    q = r'''$ErrorActionPreference='Continue';$v=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID,VolumeName,FileSystem,Size,FreeSpace,ProviderName);$d=@(foreach($x in $v){$p=$x.DeviceID+'\';$dirs=@();try{$dirs=@(Get-ChildItem -LiteralPath $p -Directory -Force -ErrorAction Stop | Select-Object -First 100 Name,CreationTimeUtc,LastWriteTimeUtc,Attributes)}catch{};[PSCustomObject]@{drive=$x;top_level_directory_count=$dirs.Count;top_level_directories=$dirs}});[PSCustomObject]@{fixed_volume_count=$v.Count;volumes=$d;directory_limit_per_volume=100}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-001", q)


def run_file_002():
    q = r'''$ErrorActionPreference='Continue';$roots=@((Join-Path $env:USERPROFILE 'Documents'),(Join-Path $env:USERPROFILE 'Desktop'),(Join-Path $env:USERPROFILE 'Downloads'));$f=@();$denied=0;foreach($r in $roots){if(Test-Path -LiteralPath $r){try{$items=Get-ChildItem -LiteralPath $r -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 500;foreach($x in $items){if($f.Count -ge 500){break};$f += [PSCustomObject]@{FullName=$x.FullName;Length=$x.Length;Extension=$x.Extension;Attributes=[string]$x.Attributes;IsReadOnly=$x.IsReadOnly}}}catch{$denied++}}};[PSCustomObject]@{roots=$roots;file_count=$f.Count;sample_limit=500;files=$f;access_errors_observed=$denied}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-002", q, LIMITS + ["Enumeration is limited to the first 500 files encountered across Documents, Desktop and Downloads; traversal order is not a forensic selection strategy."])


def run_file_003():
    q = r'''$ErrorActionPreference='Continue';$roots=@((Join-Path $env:USERPROFILE 'Documents'),(Join-Path $env:USERPROFILE 'Desktop'),(Join-Path $env:USERPROFILE 'Downloads'));$f=@();foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($x in (Get-ChildItem -LiteralPath $r -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 500)){if($f.Count -ge 500){break};$f += [PSCustomObject]@{FullName=$x.FullName;Length=$x.Length;CreationTimeUtc=$x.CreationTimeUtc;LastWriteTimeUtc=$x.LastWriteTimeUtc;LastAccessTimeUtc=$x.LastAccessTimeUtc}}}};[PSCustomObject]@{file_count=$f.Count;sample_limit=500;timestamp_semantics='Filesystem timestamps; may be modified or affected by copy, restore, application and filesystem behaviour';files=$f}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-003", q)


def run_file_004():
    q = r'''$ErrorActionPreference='Continue';$roots=@((Join-Path $env:USERPROFILE 'Documents'),(Join-Path $env:USERPROFILE 'Desktop'));$out=@();foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($x in (Get-ChildItem -LiteralPath $r -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 200)){if($out.Count -ge 200){break};try{$s=@(Get-Item -LiteralPath $x.FullName -Stream * -ErrorAction Stop | Where-Object {$_.Stream -ne ':$DATA'} | Select-Object FileName,Stream,Length);foreach($z in $s){$out += $z}}catch{}}}};[PSCustomObject]@{named_stream_count=$out.Count;file_sample_limit=200;streams=$out}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-004", q, LIMITS + ["Only the first 200 accessible files in Documents and Desktop are checked; stream enumeration support depends on NTFS and PowerShell version."])


def run_file_005():
    q = r'''$ErrorActionPreference='Continue';$rows=@();$roots=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {$_.DeviceID+'\$Recycle.Bin'});foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($sid in (Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction SilentlyContinue)){foreach($x in (Get-ChildItem -LiteralPath $sid.FullName -File -Force -ErrorAction SilentlyContinue | Select-Object -First 500)){if($rows.Count -ge 1000){break};$rows += [PSCustomObject]@{Path=$x.FullName;Name=$x.Name;Length=$x.Length;CreationTimeUtc=$x.CreationTimeUtc;LastWriteTimeUtc=$x.LastWriteTimeUtc}}}}};[PSCustomObject]@{recycle_bin_roots=$roots;item_file_count=$rows.Count;sample_limit=1000;items=$rows}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-005", q, LIMITS + ["Recycle Bin access may be restricted; the item and metadata file relationship is not decoded by this test."])


def run_file_006():
    q = r'''$ErrorActionPreference='Continue';$rows=@();$roots=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {$_.DeviceID+'\$Recycle.Bin'});foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($sid in (Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction SilentlyContinue)){foreach($x in (Get-ChildItem -LiteralPath $sid.FullName -File -Force -ErrorAction SilentlyContinue | Select-Object -First 500)){if($rows.Count -ge 1000){break};$rows += [PSCustomObject]@{Name=$x.Name;Length=$x.Length;IsMetadataFile=($x.Name -like '$I*');IsRecycledItemFile=($x.Name -like '$R*');LastWriteTimeUtc=$x.LastWriteTimeUtc}}}}};[PSCustomObject]@{artefact_count=$rows.Count;artefacts=$rows;metadata_contents_parsed=$false}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-006", q, LIMITS + ["Recycle Bin $I metadata contents are not parsed; pairing $I and $R names is not performed here."])


def run_file_007():
    q = r'''$ErrorActionPreference='Continue';$v=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Where-Object {$_.FileSystem -eq 'NTFS'} | Select-Object -ExpandProperty DeviceID);$o=@();foreach($d in $v){$raw=@(& fsutil.exe usn queryjournal $d 2>&1);$code=$LASTEXITCODE;$o += [PSCustomObject]@{Volume=$d;ExitCode=$code;QueryOutput=@($raw)}};[PSCustomObject]@{ntfs_volume_count=$v.Count;volumes=$o;journal_records_dumped=$false}|ConvertTo-Json -Depth 4 -Compress'''
    return _run("FILE-007", q, LIMITS + ["Only fsutil queryjournal metadata output is collected; no USN records are dumped or parsed. Permission failures are retained as query output and exit codes."])


def run_file_008():
    q = r'''$ErrorActionPreference='Continue';$v=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID,VolumeName,FileSystem,VolumeSerialNumber,Size,FreeSpace);$o=@(foreach($d in $v){[PSCustomObject]@{Drive=$d.DeviceID;FileSystem=$d.FileSystem;VolumeName=$d.VolumeName;VolumeSerialNumber=$d.VolumeSerialNumber;MftEntryParsingPerformed=$false}});[PSCustomObject]@{volumes=$o;mft_raw_records_acquired=$false;mft_parsed=$false}|ConvertTo-Json -Depth 4 -Compress'''
    return _run("FILE-008", q, LIMITS + ["This test does not read or parse the $MFT; MFT examination requires a separate validated acquisition/parser workflow."])


def _event_query(test_id: str, ids: list[int], days: int, mode: str):
    id_text = ",".join(map(str, ids))
    filter_expr = "$true"
    if mode == "create":
        filter_expr = "(($mask -band 0x2) -ne 0 -or ($mask -band 0x4) -ne 0)"
    elif mode == "modify":
        filter_expr = "(($mask -band 0x2) -ne 0 -or ($mask -band 0x4) -ne 0x0)"
    elif mode == "delete":
        filter_expr = "($id -eq 4660 -or (($mask -band 0x10000) -ne 0))"
    q = r'''$ErrorActionPreference='Stop';$ids=@(__IDS__);$start=(Get-Date).AddDays(-__DAYS__);$status='events_found';$ev=@();try{$ev=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=$ids;StartTime=$start} -MaxEvents 300 -ErrorAction Stop | ForEach-Object {$id=$_.Id;$xml=[xml]$_.ToXml();$d=@{};foreach($n in $xml.Event.EventData.Data){if($n.Name){$d[$n.Name]=[string]$n.'#text'}};$mask=0;try{$mask=[Convert]::ToInt32(([string]$d['AccessMask'] -replace '^0x',''),16)}catch{};if(__FILTER__){[PSCustomObject]@{EventId=$id;RecordId=$_.RecordId;TimeCreatedUtc=$_.TimeCreated.ToUniversalTime().ToString('o');SubjectUserName=$d['SubjectUserName'];SubjectDomainName=$d['SubjectDomainName'];ObjectName=$d['ObjectName'];ProcessName=$d['ProcessName'];AccessMask=$d['AccessMask'];AccessList=$d['AccessList']}}})}catch{$m=$_.Exception.Message;$f=[string]$_.FullyQualifiedErrorId;if($m -match 'No events were found|No events found' -or $f -match 'NoMatchingEventsFound'){$status='no_matching_events';$ev=@()}elseif($m -match 'access is denied|unauthorized'){$status='access_denied'}else{throw}};[PSCustomObject]@{requested_event_ids=$ids;window_days=__DAYS__;query_status=$status;returned_count=$ev.Count;limit=300;events=$ev}|ConvertTo-Json -Depth 6 -Compress'''
    q = q.replace("__IDS__", id_text).replace("__DAYS__", str(days)).replace("__FILTER__", filter_expr)
    result = _run(test_id, q, LIMITS + ["Security event collection depends on audit policy, SACL coverage, log retention and permissions.", "Event 4663 records an audited use of an object access right; it is not a universal file-access log.", "Access-mask classification is a triage filter and must be validated against the event version and access list; event 4660 does not identify the deleted object's name by itself."], timeout=70)
    if result.get("data", {}).get("query_status") == "access_denied":
        result["collection"]["status"] = "partial"
        result["collection"]["error"] = "Security log query was denied; no event absence can be inferred."
    return result


def run_file_009(): return _event_query("FILE-009", [4663], 30, "all")
def run_file_010(): return _event_query("FILE-010", [4663], 30, "create")
def run_file_011(): return _event_query("FILE-011", [4663], 30, "modify")
def run_file_012(): return _event_query("FILE-012", [4660,4663], 30, "delete")


def run_file_013():
    q = r'''$ErrorActionPreference='Continue';$roots=@((Join-Path $env:USERPROFILE 'Documents'),(Join-Path $env:USERPROFILE 'Desktop'));$out=@();$fail=0;foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($x in (Get-ChildItem -LiteralPath $r -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 50)){if($out.Count -ge 50){break};try{$h=Get-FileHash -LiteralPath $x.FullName -Algorithm SHA256 -ErrorAction Stop;$out += [PSCustomObject]@{Path=$x.FullName;Length=$x.Length;LastWriteTimeUtc=$x.LastWriteTimeUtc;Algorithm='SHA256';Hash=$h.Hash}}catch{$fail++}}}};[PSCustomObject]@{hash_count=$out.Count;hash_limit=50;hash_failures=$fail;files=$out}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-013", q, LIMITS + ["This reads file contents to hash at most 50 files in Documents and Desktop; the sample is bounded but not a full-volume hash manifest. Files can change during collection; hashes should be repeated on a preserved evidence copy for formal verification."], timeout=90)


def run_file_014():
    q = r'''$ErrorActionPreference='Continue';$roots=@((Join-Path $env:USERPROFILE 'Documents'),(Join-Path $env:USERPROFILE 'Desktop'),(Join-Path $env:USERPROFILE 'Downloads'));$f=@();foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($x in (Get-ChildItem -LiteralPath $r -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 500)){if($f.Count -ge 500){break};$f += [PSCustomObject]@{Path=$x.FullName;Name=$x.Name;Length=$x.Length}}}};$groups=@($f | Group-Object Length | Where-Object {$_.Count -gt 1} | ForEach-Object {[PSCustomObject]@{Length=[int64]$_.Name;Count=$_.Count;Paths=@($_.Group|Select-Object -ExpandProperty Path)}});[PSCustomObject]@{files_sampled=$f.Count;sample_limit=500;same_size_groups=$groups;byte_identity_verified=$false}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-014", q, LIMITS + ["Same-size files are only duplicate candidates; content hashes are required to establish byte identity."])


def run_file_015():
    q = r'''$ErrorActionPreference='Continue';$paths=@($env:USERPROFILE,(Join-Path $env:USERPROFILE 'Documents'),(Join-Path $env:USERPROFILE 'Desktop'),(Join-Path $env:USERPROFILE 'Downloads'));$out=@();foreach($p in $paths){if(Test-Path -LiteralPath $p){try{$a=Get-Acl -LiteralPath $p -ErrorAction Stop;$out += [PSCustomObject]@{Path=$p;Owner=$a.Owner;Access=@($a.Access|Select-Object -First 100 IdentityReference,FileSystemRights,AccessControlType,IsInherited,InheritanceFlags,PropagationFlags);AccessRuleCount=@($a.Access).Count}}catch{$out += [PSCustomObject]@{Path=$p;AclStatus='unavailable';Error=$_.Exception.Message}}}};[PSCustomObject]@{path_count=$out.Count;paths=$out}|ConvertTo-Json -Depth 6 -Compress'''
    return _run("FILE-015", q, LIMITS + ["ACLs are a point-in-time view and may be affected by inherited rules, group membership, privileges and effective-access semantics."])


def run_file_016():
    q = r'''$ErrorActionPreference='Continue';$roots=@((Join-Path $env:USERPROFILE 'Documents'),(Join-Path $env:USERPROFILE 'Desktop'));$out=@();foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($x in (Get-ChildItem -LiteralPath $r -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 200)){if($out.Count -ge 200){break};try{$a=Get-Acl -LiteralPath $x.FullName -ErrorAction Stop;$out += [PSCustomObject]@{Path=$x.FullName;Owner=$a.Owner}}catch{}}}};[PSCustomObject]@{ownership_rows=$out.Count;sample_limit=200;files=$out}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-016", q, LIMITS + ["Only owner metadata for at most 200 accessible files is collected; ownership does not establish who created or last used a file."])


def run_file_017():
    q = r'''$ErrorActionPreference='Continue';$p=Join-Path $env:APPDATA 'Microsoft\Windows\Recent';$f=@();if(Test-Path -LiteralPath $p){$f=@(Get-ChildItem -LiteralPath $p -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 500 Name,Length,CreationTimeUtc,LastWriteTimeUtc,Extension)};[PSCustomObject]@{recent_folder=$p;folder_exists=(Test-Path -LiteralPath $p);item_count=$f.Count;items=$f}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-017", q, LIMITS + ["Recent-folder contents are user/profile-specific and can be cleared or altered; entries are not proof that a target file remains present."])


def run_file_018():
    q = r'''$ErrorActionPreference='Continue';$roots=@((Join-Path $env:APPDATA 'Microsoft\Windows\Recent'),(Join-Path $env:USERPROFILE 'Desktop'));$out=@();foreach($r in $roots){if(Test-Path -LiteralPath $r){foreach($x in (Get-ChildItem -LiteralPath $r -Filter '*.lnk' -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 300)){if($out.Count -ge 300){break};try{$s=(New-Object -ComObject WScript.Shell).CreateShortcut($x.FullName);$out += [PSCustomObject]@{Shortcut=$x.FullName;TargetPath=$s.TargetPath;ArgumentsPresent=([string]::IsNullOrWhiteSpace($s.Arguments) -eq $false);WorkingDirectory=$s.WorkingDirectory;LastWriteTimeUtc=$x.LastWriteTimeUtc}}catch{$out += [PSCustomObject]@{Shortcut=$x.FullName;ParseStatus='unavailable'}}}}};[PSCustomObject]@{shortcut_count=$out.Count;sample_limit=300;shortcuts=$out}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-018", q, LIMITS + ["Shortcut targets may be stale, relative or unavailable; shortcut metadata alone does not prove the target was executed or opened."])


def run_file_019():
    q = r'''$ErrorActionPreference='Continue';$base=Join-Path $env:APPDATA 'Microsoft\Windows\Recent\AutomaticDestinations';$custom=Join-Path $env:APPDATA 'Microsoft\Windows\Recent\CustomDestinations';$out=@();foreach($p in @($base,$custom)){if(Test-Path -LiteralPath $p){foreach($x in (Get-ChildItem -LiteralPath $p -File -Force -ErrorAction SilentlyContinue | Select-Object -First 500)){if($out.Count -ge 1000){break};$out += [PSCustomObject]@{Path=$x.FullName;Name=$x.Name;Length=$x.Length;CreationTimeUtc=$x.CreationTimeUtc;LastWriteTimeUtc=$x.LastWriteTimeUtc}}}};[PSCustomObject]@{jump_list_file_count=$out.Count;sample_limit=1000;files=$out;records_parsed=$false}|ConvertTo-Json -Depth 5 -Compress'''
    return _run("FILE-019", q, LIMITS + ["Jump List binary contents are not parsed; filenames and timestamps do not identify every referenced target or user action."])


def run_file_020():
    q = r'''$ErrorActionPreference='Continue';$now=(Get-Date).ToUniversalTime().ToString('o');$recent=Join-Path $env:APPDATA 'Microsoft\Windows\Recent';$auto=Join-Path $recent 'AutomaticDestinations';$custom=Join-Path $recent 'CustomDestinations';$pf=Join-Path $env:WINDIR 'Prefetch';$vol=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID,FileSystem);$r=[PSCustomObject]@{collected_at_utc=$now;volumes=$vol;recent_folder_present=(Test-Path -LiteralPath $recent);automatic_jump_lists_present=(Test-Path -LiteralPath $auto);custom_jump_lists_present=(Test-Path -LiteralPath $custom);prefetch_folder_present=(Test-Path -LiteralPath $pf);usn_journal_query_performed=$false;historical_timeline_reconstructed=$false};$r|ConvertTo-Json -Depth 4 -Compress'''
    return _run("FILE-020", q, LIMITS + ["This is an artefact coverage snapshot only; it does not correlate records into a complete timeline or normalise all timestamp sources."])


RUNNERS = {f"FILE-{i:03d}": globals()[f"run_file_{i:03d}"] for i in range(1, 21)}
