[CmdletBinding()]
param(
    [string]$SourcePythonRoot = (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312'),
    [string]$ClientAccount = "$env:USERDOMAIN\$env:USERNAME"
)
$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell window.'
    }
}
function Invoke-Icacls([string[]]$Arguments, [string]$Failure) {
    & icacls.exe @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw $Failure }
}

Assert-Admin
$source = (Resolve-Path -LiteralPath $SourcePythonRoot).Path
$sourcePython = Join-Path $source 'python.exe'
if (-not (Test-Path -LiteralPath $sourcePython)) { throw "python.exe not found under $source" }
$sourceCheck = & $sourcePython -c "import sys, win32service, win32pipe, win32security; print(sys.version_info[:2]); print('PYWIN32_OK')" 2>&1
if ($LASTEXITCODE -ne 0 -or ($sourceCheck -join "`n") -notmatch 'PYWIN32_OK') {
    throw "Source Python must be Python 3.12 with pywin32. Check failed: $sourceCheck"
}

$client = New-Object Security.Principal.NTAccount($ClientAccount)
$clientSid = $client.Translate([Security.Principal.SecurityIdentifier]).Value
$programRoot = Join-Path $env:ProgramFiles 'NoExiF'
$runtime = Join-Path $programRoot 'PrivilegedService'
$dataRoot = Join-Path $env:ProgramData 'NoExiF\PrivilegedForensics'
$serviceName = 'NoExiFPrivilegedForensics'

if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw "A service named $serviceName already exists. This provisioning script will not modify an existing service."
}
if (Test-Path -LiteralPath $runtime) {
    throw "Protected runtime already exists: $runtime. Nothing was overwritten."
}

$createdProgramRoot = $false
$createdRuntime = $false
try {
    if (-not (Test-Path $programRoot)) {
        New-Item -ItemType Directory -Path $programRoot -Force | Out-Null
        $createdProgramRoot = $true
    }
    New-Item -ItemType Directory -Path $runtime -Force | Out-Null
    $createdRuntime = $true

    # Copy the complete Python distribution, including the already-installed pywin32 package.
    & robocopy.exe $source $runtime /E /COPY:DAT /DCOPY:DAT /R:2 /W:2 /XJ /NFL /NDL /NJH /NJS
    $robocopyCode = $LASTEXITCODE
    if ($robocopyCode -ge 8) { throw "Python runtime copy failed (robocopy exit $robocopyCode)." }

    $appSource = Join-Path $PSScriptRoot '..\..\backend\app'
    $appSource = (Resolve-Path -LiteralPath $appSource).Path
    $appTarget = Join-Path $runtime 'app'
    New-Item -ItemType Directory -Path $appTarget -Force | Out-Null
    foreach ($file in @('__init__.py', 'privileged_forensics_core.py', 'privileged_forensics_service.py')) {
        $from = Join-Path $appSource $file
        if (-not (Test-Path -LiteralPath $from)) { throw "Required service module missing: $from" }
        Copy-Item -LiteralPath $from -Destination $appTarget
    }

    # The service runtime is readable/executable by ordinary users, but writable only by SYSTEM/Admins.
    Invoke-Icacls @($runtime, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)(F)', '*S-1-5-32-544:(OI)(CI)(F)', '*S-1-5-32-545:(OI)(CI)(RX)', '/T', '/C') 'Failed to protect runtime ACLs.'

    # Service data is private to SYSTEM and Administrators; the service runs as LocalSystem.
    New-Item -ItemType Directory -Path $dataRoot -Force | Out-Null
    Invoke-Icacls @($dataRoot, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)(F)', '*S-1-5-32-544:(OI)(CI)(F)', '/T', '/C') 'Failed to protect service data ACLs.'

    $runtimePython = Join-Path $runtime 'python.exe'
    $env:PYTHONPATH = $runtime
    $verify = & $runtimePython -c "import sys, win32service, win32pipe, win32security; import app.privileged_forensics_core, app.privileged_forensics_service; print(sys.version); print('RUNTIME_IMPORTS_OK')" 2>&1
    if ($LASTEXITCODE -ne 0 -or ($verify -join "`n") -notmatch 'RUNTIME_IMPORTS_OK') {
        throw "Protected runtime verification failed: $verify"
    }

    # Verify standard Users cannot write the protected runtime.
    $acl = Get-Acl -LiteralPath $runtime
    $userWrite = $acl.Access | Where-Object {
        $_.IdentityReference.Value -match 'BUILTIN\\Users|S-1-5-32-545' -and
        (($_.FileSystemRights.ToString()) -match 'Write|Modify|FullControl') -and
        $_.AccessControlType -eq 'Allow'
    }
    if ($userWrite) { throw 'Standard Users have write-capable access to the protected runtime.' }

    Write-Host ''
    Write-Host 'PROTECTED RUNTIME PROVISIONED' -ForegroundColor Green
    Write-Host "Runtime: $runtime"
    Write-Host "Data:    $dataRoot"
    Write-Host "Client:  $ClientAccount ($clientSid)"
    Write-Host 'Python/pywin32/service imports: verified'
    Write-Host 'Service registered or started: NO'
}
catch {
    if ($createdRuntime -and (Test-Path -LiteralPath $runtime)) {
        Remove-Item -LiteralPath $runtime -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($createdProgramRoot -and (Test-Path -LiteralPath $programRoot)) {
        Remove-Item -LiteralPath $programRoot -Force -ErrorAction SilentlyContinue
    }
    throw
}
