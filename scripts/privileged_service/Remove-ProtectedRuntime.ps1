[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param()
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell window.'
}
$serviceName = 'NoExiFPrivilegedForensics'
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($service) {
    throw "Service $serviceName exists. Uninstall the service first using the separately reviewed service-removal procedure. Runtime was not removed."
}
$runtime = Join-Path $env:ProgramFiles 'NoExiF\PrivilegedService'
if (Test-Path -LiteralPath $runtime) {
    if ($PSCmdlet.ShouldProcess($runtime, 'Remove protected standalone Python runtime')) {
        # Take ownership only for this explicitly requested removal, then delete the runtime.
        & takeown.exe /F $runtime /R /D Y | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'takeown failed; runtime was not removed.' }
        & icacls.exe $runtime /grant '*S-1-5-32-544:(OI)(CI)(F)' /T /C | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'ACL recovery failed; runtime was not removed.' }
        Remove-Item -LiteralPath $runtime -Recurse -Force
    }
}
Write-Host 'Runtime removal complete. ProgramData service configuration/audit data was preserved.'
