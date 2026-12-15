@echo off
setlocal
 title NoExiF Launcher

rem NoExiF's DPAPI-protected trust material belongs to the noexi Windows profile.
rem Run the main backend as this standard user; do not elevate this launcher.
set "EXPECTED_USER=noexi"
set "EXPECTED_PROFILE=C:\Users\noexi"
set "ROOT=C:\Users\noexi\Music\NoExiF"
set "PYTHON=%ROOT%\.venv\Scripts\python.exe"
set "ANCHOR=C:\Users\noexi\AppData\Local\NoExiF\TrustAnchor"

 echo ==========================================
 echo             NoExiF Launcher
 echo ==========================================
 echo.

if /I not "%USERNAME%"=="%EXPECTED_USER%" (
    echo ERROR: Start NoExiF as Windows user %EXPECTED_USER%.
    echo Current user: %USERNAME%
    pause
    exit /b 1
)

if /I not "%USERPROFILE%"=="%EXPECTED_PROFILE%" (
    echo ERROR: Unexpected Windows profile: %USERPROFILE%
    pause
    exit /b 1
)

if /I not "%LOCALAPPDATA%"=="%EXPECTED_PROFILE%\AppData\Local" (
    echo ERROR: Unexpected LOCALAPPDATA: %LOCALAPPDATA%
    pause
    exit /b 1
)

if not exist "%PYTHON%" (
    echo ERROR: Python not found: %PYTHON%
    pause
    exit /b 1
)
if not exist "%ROOT%\backend\app\main.py" (
    echo ERROR: Backend entry file not found.
    pause
    exit /b 1
)
if not exist "%ROOT%\frontend-admin\package.json" (
    echo ERROR: Admin frontend package.json not found.
    pause
    exit /b 1
)
if not exist "%ANCHOR%\blockchain_audit_head_public.ed25519" (
    echo ERROR: Signed audit public key not found: %ANCHOR%
    pause
    exit /b 1
)
if not exist "%ANCHOR%\blockchain_transactions.audit_head.json" (
    echo ERROR: Signed audit head not found: %ANCHOR%
    pause
    exit /b 1
)

netstat -ano | findstr /R /C:":8000 .*LISTENING" >nul
if not errorlevel 1 (
    echo ERROR: Port 8000 is already in use.
    echo Stop the existing backend before starting NoExiF.
    pause
    exit /b 1
)

where ollama >nul 2>&1
if errorlevel 1 (
    echo ERROR: Ollama is not available in PATH.
    pause
    exit /b 1
)

echo [1/3] Starting Ollama service only (no prompt or model generation)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 ^| Out-Null; exit 0 } catch { exit 1 }"
if errorlevel 1 (
    start "NoExiF - Ollama Service" /min cmd.exe /c "ollama serve"
    timeout /t 3 /nobreak >nul
) else (
    echo Ollama service is already running.
)

echo.
echo [2/3] Starting FastAPI backend as %USERNAME%...
rem Checkpoint signing is delegated to the broker running under the original DPAPI key owner.
set "NOEXIF_CHECKPOINT_SIGNING_MODE=broker"
set "NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE=%ProgramData%\NoExiF\CheckpointSigning\bridge.token"
if not exist "%NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE%" (
    echo WARNING: Checkpoint signing bridge token is not installed.
    echo Checkpoint creation will fail closed until the daudt broker is configured.
)
start "NoExiF - Backend" /D "%ROOT%\backend" "%PYTHON%" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

timeout /t 3 /nobreak >nul

echo [3/3] Starting admin website as standard user...
start "NoExiF - Admin Website" /D "%ROOT%\frontend-admin" cmd.exe /k "npm.cmd run dev"

echo.
echo Startup commands launched.
echo TrustAnchor:  %ANCHOR%
echo Backend docs: http://127.0.0.1:8000/docs
echo Website:      http://127.0.0.1:5173/
echo Ollama API:   http://127.0.0.1:11434
echo.
echo Ollama is running as a service; this launcher does not generate a response.
echo Keep the backend and website windows open.
pause
