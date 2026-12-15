[CmdletBinding()]
param(
    [string]$RuntimeRoot = "$env:ProgramFiles\NoExiF\PrivilegedService",
    [string]$ServiceName = 'NoExiFPrivilegedForensics'
)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run from an elevated Administrator PowerShell window.' }
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$source = Join-Path $projectRoot 'backend\app\privileged_forensics_service.py'
$destination = Join-Path $RuntimeRoot 'app\privileged_forensics_service.py'
if (-not (Test-Path -LiteralPath $source)) { throw "Updated service module not found: $source" }
if (-not (Test-Path -LiteralPath $destination)) { throw "Protected runtime service module not found: $destination" }
$svc = Get-Service -Name $ServiceName -ErrorAction Stop
if ($svc.Status -eq 'Running') {
    Stop-Service -Name $ServiceName -Force
    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
Copy-Item -LiteralPath $source -Destination $destination -Force
& icacls.exe $destination /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' '*S-1-5-32-545:(RX)' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not apply protected service-module ACL.' }
Start-Service -Name $ServiceName
(Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
Write-Host "Updated $ServiceName with Stage 6.15.4 and confirmed it is running." -ForegroundColor Green
Write-Host "Module: $destination"
Write-Host "Audit: $env:ProgramData\NoExiF\PrivilegedForensics\service_audit.jsonl"
