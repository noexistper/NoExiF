[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ClientAccount
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw "Project virtualenv Python not found: $python" }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an elevated PowerShell window.'
}
$account = New-Object System.Security.Principal.NTAccount($ClientAccount)
$sid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
$programData = Join-Path $env:ProgramData 'NoExiF\PrivilegedForensics'
New-Item -ItemType Directory -Force -Path $programData | Out-Null
$configPath = Join-Path $programData 'service.json'
$configJson = @{ client_sid = $sid } | ConvertTo-Json
[System.IO.File]::WriteAllText($configPath, $configJson, (New-Object System.Text.UTF8Encoding($false)))

# Restrict configuration and audit directory to SYSTEM, Administrators, and the service client (read only).
& icacls $programData /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' "*$($sid):(OI)(CI)(RX)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to apply privileged-service directory ACL.' }
& icacls $configPath /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to apply service configuration ACL.' }

Push-Location (Join-Path $root 'backend')
try {
    & $python -m pip install 'pywin32>=306'
    if ($LASTEXITCODE -ne 0) { throw 'pywin32 installation failed.' }
    $postInstall = Join-Path (Split-Path $python) 'pywin32_postinstall.py'
    if (Test-Path $postInstall) {
        & $python $postInstall -install
        if ($LASTEXITCODE -ne 0) { throw 'pywin32 post-install registration failed.' }
    }
    $env:PYTHONPATH = (Join-Path $root 'backend')
    & $python -m app.privileged_forensics_service --startup auto install
    if ($LASTEXITCODE -ne 0) { throw 'Windows service installation failed.' }
    & $python -m app.privileged_forensics_service start
    if ($LASTEXITCODE -ne 0) { throw 'Windows service start failed.' }
}
finally { Pop-Location }
Write-Host "NoExiF privileged service installed. Allowed client: $ClientAccount ($sid)"
Write-Host "Named pipe: \\.\pipe\NoExiF.PrivilegedForensics.v1"
