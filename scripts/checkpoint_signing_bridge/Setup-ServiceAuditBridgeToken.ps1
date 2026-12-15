param(
    [string]$TokenDirectory = "$env:ProgramData\NoExiF\CheckpointSigning",
    [string]$AuditDirectory = "$env:ProgramData\NoExiF\PrivilegedForensics"
)
$ErrorActionPreference = 'Stop'
if ($env:USERNAME -ne 'daudt') { throw 'Run this setup while signed in as the existing DPAPI key owner account daudt.' }
if (-not (Test-Path -LiteralPath $AuditDirectory -PathType Container)) { throw "Privileged service audit directory not found: $AuditDirectory" }
New-Item -ItemType Directory -Force -Path $TokenDirectory | Out-Null
$tokenPath = Join-Path $TokenDirectory 'service_audit_bridge.token'
$brokerAccount = "$($env:USERDOMAIN)\$($env:USERNAME)"
$publicSource = Join-Path $env:LOCALAPPDATA 'NoExiF\TrustAnchor\public_key.ed25519'
$publicTarget = Join-Path $TokenDirectory 'public_key.ed25519'
if (-not (Test-Path -LiteralPath $publicSource -PathType Leaf)) { throw "Existing pinned public key not found: $publicSource" }
if (Test-Path -LiteralPath $publicTarget) {
    $sourceHash = (Get-FileHash -LiteralPath $publicSource -Algorithm SHA256).Hash
    $targetHash = (Get-FileHash -LiteralPath $publicTarget -Algorithm SHA256).Hash
    if ($sourceHash -ne $targetHash) { throw 'Existing ProgramData public key does not match the broker account public key. Refusing to replace it.' }
} else {
    Copy-Item -LiteralPath $publicSource -Destination $publicTarget
}
if (Test-Path -LiteralPath $tokenPath) { throw "Token already exists; refusing to replace it: $tokenPath" }
$bytes = New-Object byte[] 48
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
[System.IO.File]::WriteAllText($tokenPath, [Convert]::ToBase64String($bytes), [System.Text.Encoding]::ASCII)
# Token file: SYSTEM can read it; broker owner and Administrators control it.
& icacls.exe $tokenPath /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:R" "BUILTIN\Administrators:F" "${brokerAccount}:F" | Out-Null
if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $tokenPath -Force; throw 'Could not apply service-audit token ACL.' }
& icacls.exe $publicTarget /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:R" "BUILTIN\Administrators:F" "${brokerAccount}:R" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not apply pinned public-key ACL.' }
# Broker runs as daudt and needs read-only access to the audit evidence files.
& icacls.exe $AuditDirectory /grant "${brokerAccount}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not grant broker read access to the service audit directory.' }
Write-Host "Created separate service-audit token: $tokenPath"
Write-Host "Pinned public key: $publicTarget"
Write-Host "Token ACL: SYSTEM read; Administrators and $brokerAccount full control."
Write-Host "Audit directory: $AuditDirectory (broker read-only access)."
Write-Host 'The existing bridge.token and signing keys were not changed.'
