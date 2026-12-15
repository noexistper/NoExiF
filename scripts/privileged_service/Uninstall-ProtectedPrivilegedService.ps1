$ErrorActionPreference = 'Stop'
$serviceName = 'NoExiFPrivilegedForensics'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run from an elevated Administrator PowerShell window.' }
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') { & sc.exe stop $serviceName | Out-Null; Start-Sleep -Seconds 2 }
    $runtimePython = "$env:ProgramFiles\NoExiF\PrivilegedService\python.exe"
    if (Test-Path $runtimePython) {
        $env:PYTHONPATH = "$env:ProgramFiles\NoExiF\PrivilegedService"
        Push-Location "$env:ProgramFiles\NoExiF\PrivilegedService"
        try { & $runtimePython -m app.privileged_forensics_service remove; if ($LASTEXITCODE -ne 0) { throw 'pywin32 service removal failed.' } }
        finally { Pop-Location }
    }
    & sc.exe delete $serviceName | Out-Null
}
Write-Host 'Service removed if present. Protected runtime, configuration and audit logs were retained.' -ForegroundColor Green
