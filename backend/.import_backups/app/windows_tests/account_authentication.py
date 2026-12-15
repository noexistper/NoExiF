"""Read-only Windows account and authentication metadata tests for NoExiF.

No passwords, password hashes, LSA secrets, DPAPI material, or cached credential
contents are accessed. PowerShell commands are fixed internal queries only.
"""
from __future__ import annotations

from typing import Any

from backend.app.windows_tests.system_inventory import (
    _is_windows, _powershell_json, _result, _unsupported,
)

COLLECTOR_VERSION = "1.0.0"

TEST_DEFINITIONS: list[dict[str, Any]] = [
    {"test_id": "ACC-001", "name": "Local user account inventory", "category": "ACC", "description": "List local user account names, SIDs and account metadata.", "risk": "read_only", "required_privileges": "standard_user; some fields may be restricted", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-002", "name": "Local group inventory", "category": "ACC", "description": "List local group names, SIDs and descriptions.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-003", "name": "Local group membership", "category": "ACC", "description": "Enumerate local group membership and principal metadata.", "risk": "read_only", "required_privileges": "standard_user; domain principals may be unresolved", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-004", "name": "Account status and lifecycle metadata", "category": "ACC", "description": "Collect enabled, locked, last-logon and password-age metadata for local accounts.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-005", "name": "Password policy configuration", "category": "ACC", "description": "Collect effective local password policy metadata.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-006", "name": "Account lockout policy configuration", "category": "ACC", "description": "Collect account lockout threshold and duration policy metadata.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-007", "name": "Current logon session inventory", "category": "ACC", "description": "Collect current Windows logon session type and session metadata.", "risk": "read_only", "required_privileges": "standard_user; account correlation may be restricted", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-008", "name": "Logon audit policy configuration", "category": "ACC", "description": "Record audit policy settings relevant to logon and account activity.", "risk": "read_only", "required_privileges": "standard_user; policy visibility may vary", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-009", "name": "Recent failed logon event metadata", "category": "ACC", "description": "Summarise recent Security event 4625 records within a bounded 30-day window.", "risk": "read_only", "required_privileges": "Security log read permission or administrator", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-010", "name": "Recent successful logon event metadata", "category": "ACC", "description": "Summarise recent Security event 4624 records within a bounded 30-day window.", "risk": "read_only", "required_privileges": "Security log read permission or administrator", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-011", "name": "Account creation and deletion event metadata", "category": "ACC", "description": "Summarise Security events 4720 and 4726 within a bounded 90-day window.", "risk": "read_only", "required_privileges": "Security log read permission or administrator", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-012", "name": "Security group membership change events", "category": "ACC", "description": "Summarise selected local and global group membership change events within 90 days.", "risk": "read_only", "required_privileges": "Security log read permission or administrator", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-013", "name": "Local administrators membership", "category": "ACC", "description": "Enumerate members of the built-in local Administrators group.", "risk": "read_only", "required_privileges": "standard_user; enumeration may be restricted", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-014", "name": "Remote Desktop access configuration", "category": "ACC", "description": "Collect RDP enablement and Network Level Authentication configuration metadata.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
    {"test_id": "ACC-015", "name": "Credential protection configuration metadata", "category": "ACC", "description": "Collect selected credential-protection settings without reading credential material.", "risk": "read_only", "required_privileges": "standard_user", "supported_platforms": ["Windows"]},
]


def _run(test_id: str, command: str, limitations: list[str] | None = None, timeout: int = 35) -> dict[str, Any]:
    if not _is_windows():
        return _unsupported(test_id)
    try:
        data = _powershell_json(command, timeout=timeout)
        if isinstance(data, list):
            data = {"items": data}
        return _result(test_id, "completed", data if isinstance(data, dict) else {"value": data}, limitations or [])
    except Exception as exc:
        message = str(exc)[:500]
        status = "partial" if any(x in message.lower() for x in ("access is denied", "access denied", "requested registry access", "privilege")) else "error"
        return _result(test_id, status, {}, limitations or ["The requested metadata could not be fully collected."], message)


def run_acc_001():
    return _run("ACC-001", "$ErrorActionPreference='Stop'; $x=@(Get-LocalUser | Select-Object Name,Enabled,SID,Description,AccountExpires,LastLogon,PasswordLastSet,PasswordExpires,UserMayChangePassword); [PSCustomObject]@{account_count=$x.Count;accounts=$x}|ConvertTo-Json -Depth 4 -Compress", ["Only local SAM accounts are enumerated; this is not a complete inventory of cloud or domain identities.", "Password values and hashes are never collected."])


def run_acc_002():
    return _run("ACC-002", "$ErrorActionPreference='Stop'; $x=@(Get-LocalGroup | Select-Object Name,SID,Description); [PSCustomObject]@{group_count=$x.Count;groups=$x}|ConvertTo-Json -Depth 4 -Compress", ["Only local groups are enumerated; domain group definitions are outside this query."])


def run_acc_003():
    return _run("ACC-003", "$ErrorActionPreference='Continue'; $out=@(); foreach($g in Get-LocalGroup){ try { foreach($m in (Get-LocalGroupMember -Group $g.Name -ErrorAction Stop)){ $out += [PSCustomObject]@{Group=$g.Name;Name=$m.Name;ObjectClass=$m.ObjectClass;PrincipalSource=$m.PrincipalSource;SID=[string]$m.SID} } } catch { $out += [PSCustomObject]@{Group=$g.Name;Name=$null;ObjectClass=$null;PrincipalSource=$null;SID=$null;EnumerationError=$_.Exception.Message} } }; [PSCustomObject]@{membership_rows=$out.Count;memberships=$out}|ConvertTo-Json -Depth 5 -Compress", ["Unresolved domain principals or access restrictions may result in incomplete membership rows."])


def run_acc_004():
    return _run("ACC-004", "$ErrorActionPreference='Stop'; $x=@(Get-LocalUser | Select-Object Name,SID,Enabled,LockedOut,LastLogon,PasswordLastSet,PasswordExpires,AccountExpires,PasswordRequired,UserMayChangePassword); [PSCustomObject]@{account_count=$x.Count;accounts=$x}|ConvertTo-Json -Depth 4 -Compress", ["Account status is a current snapshot; LastLogon may be absent or approximate and is not a complete authentication history."])


def _net_accounts():
    return _run("ACC-005", "$ErrorActionPreference='Stop'; $o=net.exe accounts 2>&1; [PSCustomObject]@{command='net accounts';output=@($o);exit_code=$LASTEXITCODE}|ConvertTo-Json -Depth 3 -Compress", ["The command output is locale-dependent text; preserve it as raw output and do not infer policy fields from translated labels automatically."])


def run_acc_005():
    return _net_accounts()


def run_acc_006():
    return _run("ACC-006", "$ErrorActionPreference='Stop'; $o=net.exe accounts 2>&1; [PSCustomObject]@{command='net accounts';output=@($o);exit_code=$LASTEXITCODE}|ConvertTo-Json -Depth 3 -Compress", ["Windows reports password and lockout settings together through net accounts; raw output is retained for human interpretation.", "Domain policy may override local policy."])


def run_acc_007():
    return _run("ACC-007", "$ErrorActionPreference='Stop'; $x=@(Get-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,AuthenticationPackage,StartTime,InstallDate); [PSCustomObject]@{session_count=$x.Count;sessions=$x}|ConvertTo-Json -Depth 4 -Compress", ["This is a live session snapshot; it does not prove the human identity behind a session.", "Session-to-account associations are not asserted by this test."])


def run_acc_008():
    return _run("ACC-008", "$ErrorActionPreference='Continue'; $o=auditpol.exe /get /subcategory:'Logon','Logoff','Account Lockout','Other Logon/Logoff Events','User Account Management','Security Group Management' 2>&1; [PSCustomObject]@{command='auditpol /get';output=@($o);exit_code=$LASTEXITCODE}|ConvertTo-Json -Depth 3 -Compress", ["Audit policy reports configuration, not proof that particular events were generated or retained.", "Output may be localised and policy may be centrally managed."])


def _event_query(test_id: str, event_ids: list[int], days: int):
    ids = ",".join(str(i) for i in event_ids)
    command = (
        "$ErrorActionPreference='Stop'; "
        f"$ids=@({ids}); $start=(Get-Date).AddDays(-{days}); "
        "$ev=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=$ids;StartTime=$start} -MaxEvents 200 -ErrorAction Stop | "
        "ForEach-Object { $e=[xml]$_.ToXml(); $d=@{}; foreach($n in $e.Event.EventData.Data){ if($n.Name){$d[$n.Name]=[string]$n.'#text'} }; "
        "[PSCustomObject]@{EventId=$_.Id;RecordId=$_.RecordId;TimeCreatedUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); "
        "Provider=$_.ProviderName;Computer=$_.MachineName;EventData=$d;Message=$_.Message} }); "
        f"[PSCustomObject]@{{requested_event_ids=$ids;window_days={days};returned_count=$ev.Count;limit_per_query=200;events=$ev}} | ConvertTo-Json -Depth 8 -Compress"
    )
    return _run(test_id, command, ["Only the Security log on this host is queried.", f"The query is limited to the most recent {days} days and at most 200 matching records.", "A missing event is not proof that the activity did not occur; auditing, retention, permissions and log clearing affect availability.", "Event messages may be localised; EventData fields are retained for structured review."], timeout=50)


def run_acc_009():
    return _event_query("ACC-009", [4625], 30)


def run_acc_010():
    return _event_query("ACC-010", [4624], 30)


def run_acc_011():
    return _event_query("ACC-011", [4720, 4726], 90)


def run_acc_012():
    return _event_query("ACC-012", [4728, 4729, 4732, 4733, 4756, 4757], 90)


def run_acc_013():
    return _run("ACC-013", "$ErrorActionPreference='Stop'; $g=Get-LocalGroup -SID 'S-1-5-32-544'; $m=@(Get-LocalGroupMember -Group $g.Name | Select-Object Name,ObjectClass,PrincipalSource,@{n='SID';e={[string]$_.SID}}); [PSCustomObject]@{group_name=$g.Name;group_sid=[string]$g.SID;member_count=$m.Count;members=$m}|ConvertTo-Json -Depth 5 -Compress", ["Membership is a current snapshot and may include nested or domain principals.", "Membership alone does not establish that a member used administrative privileges."])


def run_acc_014():
    return _run("ACC-014", "$ErrorActionPreference='Stop'; $p='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server'; $u='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'; $a=Get-ItemProperty -Path $p -Name fDenyTSConnections -ErrorAction SilentlyContinue; $b=Get-ItemProperty -Path $u -Name UserAuthentication -ErrorAction SilentlyContinue; [PSCustomObject]@{rdp_connections_denied=$a.fDenyTSConnections;rdp_enabled=($a.fDenyTSConnections -eq 0);network_level_authentication=$b.UserAuthentication;firewall_rules=(Get-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue | Select-Object DisplayName,Enabled,Profile,Direction,Action)}|ConvertTo-Json -Depth 5 -Compress", ["Registry and firewall state are configuration indicators, not proof that RDP was reachable or used.", "Effective access can also depend on network controls, policy and user rights assignments."])


def run_acc_015():
    return _run("ACC-015", "$ErrorActionPreference='Stop'; $lsa='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'; $cred='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest'; $p=Get-ItemProperty -Path $lsa -ErrorAction SilentlyContinue; $w=Get-ItemProperty -Path $cred -ErrorAction SilentlyContinue; $cache=Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name CachedLogonsCount -ErrorAction SilentlyContinue; [PSCustomObject]@{lsa_run_as_ppl=$p.RunAsPPL;lsa_run_as_ppl_boot=$p.RunAsPPLBoot;wdigest_use_logon_credential=$w.UseLogonCredential;cached_logons_count_configured=$cache.CachedLogonsCount;credential_material_accessed=$false}|ConvertTo-Json -Depth 4 -Compress", ["Only selected configuration values are collected; no passwords, hashes, LSA secrets, DPAPI keys or cached credential contents are accessed.", "Missing registry values are reported as null and must not be interpreted as proof that a protection is disabled; defaults and policy can vary by Windows version."])


RUNNERS = {
    "ACC-001": run_acc_001, "ACC-002": run_acc_002, "ACC-003": run_acc_003,
    "ACC-004": run_acc_004, "ACC-005": run_acc_005, "ACC-006": run_acc_006,
    "ACC-007": run_acc_007, "ACC-008": run_acc_008, "ACC-009": run_acc_009,
    "ACC-010": run_acc_010, "ACC-011": run_acc_011, "ACC-012": run_acc_012,
    "ACC-013": run_acc_013, "ACC-014": run_acc_014, "ACC-015": run_acc_015,
}
