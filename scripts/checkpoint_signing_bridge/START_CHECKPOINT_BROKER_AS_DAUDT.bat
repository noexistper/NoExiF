@echo off
setlocal
REM Run this launcher while signed in as the Windows account that owns private_key.dpapi.
set "ROOT=%~dp0..\.."
for %%I in ("%ROOT%") do set "ROOT=%%~fI"
set "PYTHONPATH=%ROOT%\backend"
set "TOKEN=%ProgramData%\NoExiF\CheckpointSigning\bridge.token"
set "NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE=%TOKEN%"
set "NOEXIF_SERVICE_AUDIT_BRIDGE_TOKEN_FILE=%ProgramData%\NoExiF\CheckpointSigning\service_audit_bridge.token"
set "NOEXIF_PRIVILEGED_AUDIT_ROOT=%ProgramData%\NoExiF\PrivilegedForensics"
set "NOEXIF_CHECKPOINT_PUBLIC_KEY_FILE=%ProgramData%\NoExiF\CheckpointSigning\public_key.ed25519"
set "NOEXIF_CASES_ROOT=%ROOT%\cases"
cd /d "%ROOT%"
if not exist "%TOKEN%" (
  echo Missing bridge token. Run Setup-CheckpointBridgeToken.ps1 as daudt first.
  pause
  exit /b 1
)
if not exist "%NOEXIF_SERVICE_AUDIT_BRIDGE_TOKEN_FILE%" (
  echo Missing service-audit token. Run Setup-ServiceAuditBridgeToken.ps1 as daudt first.
  pause
  exit /b 1
)
if not exist "%USERPROFILE%\AppData\Local\NoExiF\TrustAnchor\private_key.dpapi" (
  echo Existing checkpoint private key was not found in this account profile.
  echo Refusing to start a broker without the original identity.
  pause
  exit /b 1
)
set "PYTHON=%ROOT%\.venv\Scripts\python.exe"
if not exist "%PYTHON%" set "PYTHON=python"
REM The broker is a standalone loopback HTTP server, not a FastAPI application.
"%PYTHON%" -m app.checkpoint_signing_broker
pause
