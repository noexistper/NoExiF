[CmdletBinding()]
param(
    [string]$ProjectRoot = (Get-Location).Path,
    [string]$RuntimeRoot = "$env:ProgramFiles\NoExiF\PrivilegedService"
)
$ErrorActionPreference = 'Stop'
$serviceName = 'NoExiFPrivilegedForensics'
$source = Join-Path $ProjectRoot 'backend\app\privileged_forensics_service.py'
$runtimeApp = Join-Path $RuntimeRoot 'app'
$destination = Join-Path $runtimeApp 'privileged_forensics_service.py'

if (-not (Test-Path -LiteralPath $source)) { throw "Source file not found: $source" }
if (-not (Test-Path -LiteralPath $destination)) { throw "Protected runtime module not found: $destination" }
$svc = Get-Service -Name $serviceName -ErrorAction Stop
$wasRunning = $svc.Status -eq 'Running'
if ($wasRunning) {
    Stop-Service -Name $serviceName -Force
    (Get-Service -Name $serviceName).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
}
$backup = "$destination.backup_stage6_15_16_$(Get-Date -Format yyyyMMdd_HHmmss)"
Copy-Item -LiteralPath $destination -Destination $backup
try {
    Copy-Item -LiteralPath $source -Destination $destination -Force
    $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    $runtimeHash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
    if ($sourceHash -ne $runtimeHash) { throw 'Protected runtime hash does not match project source.' }
    if ($wasRunning) {
        Start-Service -Name $serviceName
        (Get-Service -Name $serviceName).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
    }
    Write-Host "Updated protected service module. SHA256: $runtimeHash"
    Write-Host "Backup: $backup"
    Write-Host "Audit log: $env:ProgramData\NoExiF\PrivilegedForensics\service_audit.jsonl"
    Write-Host "Audit checkpoint: $env:ProgramData\NoExiF\PrivilegedForensics\service_audit.head.json"
    Write-Host "Service state: $((Get-Service -Name $serviceName).Status)"
} catch {
    Copy-Item -LiteralPath $backup -Destination $destination -Force
    if ($wasRunning -and (Get-Service -Name $serviceName).Status -ne 'Running') { Start-Service -Name $serviceName }
    throw
}
