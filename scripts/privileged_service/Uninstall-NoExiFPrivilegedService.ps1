$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell window.'
}
Push-Location (Join-Path $root 'backend')
try {
    & $python -m app.privileged_forensics_service stop
    & $python -m app.privileged_forensics_service remove
}
finally { Pop-Location }
Write-Host 'Service removed. Audit logs and configuration were left in ProgramData.'
