param(
    [Parameter(Mandatory=$true)][string]$ClientAccount,
    [string]$TokenDirectory = "$env:ProgramData\NoExiF\CheckpointSigning"
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $TokenDirectory | Out-Null
$tokenPath = Join-Path $TokenDirectory 'bridge.token'
$bytes = New-Object byte[] 48
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$token = [Convert]::ToBase64String($bytes)
[System.IO.File]::WriteAllText($tokenPath, $token, [System.Text.Encoding]::ASCII)
# Remove inherited permissions; grant only SYSTEM, local Administrators,
# the current (broker) account, and the explicitly named API client account.
& icacls.exe $TokenDirectory /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F" "${ClientAccount}:(OI)(CI)R" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not apply token-directory ACL.' }
& icacls.exe $tokenPath /inheritance:r /grant:r "SYSTEM:F" "BUILTIN\Administrators:F" "${env:USERDOMAIN}\${env:USERNAME}:F" "${ClientAccount}:R" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not apply token-file ACL.' }
Write-Host "Bridge token created: $tokenPath"
Write-Host "Broker account: $env:USERDOMAIN\$env:USERNAME"
Write-Host "Client account: $ClientAccount"
Write-Host 'Keep this file in place. Do not copy the DPAPI private key.'
