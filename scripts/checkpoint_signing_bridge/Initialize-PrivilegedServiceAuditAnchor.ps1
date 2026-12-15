$ErrorActionPreference = 'Stop'
if ($env:USERNAME -ne 'daudt') { throw 'Run this while signed in as the existing DPAPI key owner account daudt.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$env:PYTHONPATH = Join-Path $root 'backend'
$env:NOEXIF_PRIVILEGED_AUDIT_ROOT = Join-Path $env:ProgramData 'NoExiF\PrivilegedForensics'
$env:NOEXIF_SERVICE_AUDIT_STATE_FILE = Join-Path $env:LOCALAPPDATA 'NoExiF\PrivilegedServiceAuditAnchor\anchor_state.json'
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw "Project virtual environment not found: $python" }
& $python -c "import os; from pathlib import Path; from app.checkpoint_signing_broker import _load_existing_key; from app.privileged_service_audit_anchor import initialize_anchor; _,k,p=_load_existing_key(); r=Path(os.environ['NOEXIF_PRIVILEGED_AUDIT_ROOT']); s=Path(os.environ['LOCALAPPDATA'])/'NoExiF'/'PrivilegedServiceAuditAnchor'; print(initialize_anchor(audit_path=r/'service_audit.jsonl',head_path=r/'service_audit.head.json',state_path=s/'anchor_state.json',receipt_path=s/'latest_signed_anchor.json',private_key=k,public_raw=p))"
if ($LASTEXITCODE -ne 0) { throw 'Broker-side trust anchor initialization failed.' }
