[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ClientAccount,
    [string]$RuntimeRoot = "$env:ProgramFiles\NoExiF\PrivilegedService"
)
$ErrorActionPreference = 'Stop'
$serviceName = 'NoExiFPrivilegedForensics'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$runtimePython = Join-Path $RuntimeRoot 'python.exe'
$runtimeApp = Join-Path $RuntimeRoot 'app'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run from an elevated Administrator PowerShell window.' }
if (-not (Test-Path -LiteralPath $runtimePython)) { throw "Protected Python runtime not found: $runtimePython" }
if (-not (Test-Path -LiteralPath (Join-Path $runtimeApp 'privileged_forensics_service.py'))) { throw 'Protected runtime is missing the service module. Re-run protected runtime provisioning first.' }

# Never install from the project .venv. Update only the three reviewed service modules.
$sourceApp = Join-Path $projectRoot 'backend\app'
foreach ($file in @('__init__.py','privileged_forensics_core.py','privileged_forensics_service.py')) {
    $src = Join-Path $sourceApp $file
    if (-not (Test-Path -LiteralPath $src)) { throw "Required source module missing: $src" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $runtimeApp $file) -Force
}

$account = New-Object Security.Principal.NTAccount($ClientAccount)
$sid = $account.Translate([Security.Principal.SecurityIdentifier]).Value
$dataRoot = Join-Path $env:ProgramData 'NoExiF\PrivilegedForensics'
New-Item -ItemType Directory -Force -Path $dataRoot | Out-Null
$configPath = Join-Path $dataRoot 'service.json'
$config = @{ client_sid = $sid } | ConvertTo-Json -Compress
[IO.File]::WriteAllText($configPath, $config, (New-Object Text.UTF8Encoding($false)))

# Service data: SYSTEM/Admin full; designated client read-only; no inherited broad access.
& icacls.exe $dataRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' "*$($sid):(OI)(CI)(RX)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not secure service data directory ACL.' }
& icacls.exe $configPath /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not secure service configuration ACL.' }

# Ensure the protected runtime is not writable by standard users.
& icacls.exe $RuntimeRoot /verify /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Protected runtime ACL verification failed.' }
$env:PYTHONPATH = $RuntimeRoot
Push-Location $RuntimeRoot
try {
    & $runtimePython -m app.privileged_forensics_service --startup auto install
    if ($LASTEXITCODE -ne 0) { throw 'pywin32 service registration failed.' }
    & sc.exe config $serviceName obj= LocalSystem
    if ($LASTEXITCODE -ne 0) { throw 'Could not set service account to LocalSystem.' }
    $qc = (& sc.exe qc $serviceName 2>&1 | Out-String)
    if ($qc -notmatch [regex]::Escape($RuntimeRoot)) { throw "Registered service binary path does not reference protected runtime. Details: $qc" }
    & sc.exe start $serviceName
    if ($LASTEXITCODE -ne 0) { throw 'Service start failed; inspect Windows Service Control Manager events.' }
    & sc.exe query $serviceName
} finally { Pop-Location }
Write-Host "Installed $serviceName for LocalSystem. Allowed client: $ClientAccount ($sid)" -ForegroundColor Green
Write-Host "Runtime: $RuntimeRoot"
Write-Host 'Review the service binary path and audit log before enabling application workflows.'
