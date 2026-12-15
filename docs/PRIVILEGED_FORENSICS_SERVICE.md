# Stage 6.15 — Privileged Forensics Service foundation

## Scope

This stage adds a separate Windows service host and an ACL-protected named-pipe protocol. The service is installed to run as `LocalSystem`; the pipe DACL grants access only to SYSTEM, local Administrators, and the configured NoExiF client SID. The service additionally impersonates each pipe client and compares the actual token SID with the configured SID before processing a request.

The first release deliberately exposes only two read-only operations:

- `system_summary`
- `process_inventory` (PID, parent PID, image name; no memory or command-line capture)

There is no arbitrary command execution, arbitrary path access, file write, registry write, process termination, or evidence acquisition operation in this stage. Those require separate threat modelling, operation-specific authorization, acquisition semantics, and chain-of-custody design before being added.

## Files

- `backend/app/privileged_forensics_core.py` — request schema, strict allowlist and dispatch.
- `backend/app/privileged_forensics_client.py` — Windows named-pipe client for the standard-user backend.
- `backend/app/privileged_forensics_service.py` — Windows service host, pipe ACL, client SID verification, read-only collectors and metadata-only audit log.
- `scripts/privileged_service/Install-NoExiFPrivilegedService.ps1` — elevated installation and client SID configuration.
- `scripts/privileged_service/Uninstall-NoExiFPrivilegedService.ps1` — service removal without deleting logs/configuration.

## Install (Windows only)

Run elevated PowerShell from the project root, using the account that administers the workstation:

```powershell
.\scripts\privileged_service\Install-NoExiFPrivilegedService.ps1 -ClientAccount 'NOEXI19TPER\noexi'
```

The installer installs `pywin32` into the project virtual environment, writes the allowed client SID to `%ProgramData%\NoExiF\PrivilegedForensics\service.json`, applies restrictive ACLs, and installs/starts the Windows service.

## Client usage

From the backend environment, call the client module from Python:

```python
from app.privileged_forensics_client import request_privileged_operation

result = request_privileged_operation("system_summary")
# or: request_privileged_operation("process_inventory")
```

This stage supplies the service and client library but does not automatically route existing dashboard collectors through it. Integration is intentionally deferred until the service has been installed and its Windows ACL, identity, start/stop, and named-pipe behaviour have been validated on the target workstation.

## Operational security notes

- The service runs as LocalSystem. This is highly privileged; do not install it on shared or untrusted machines.
- The named pipe is local-only and its DACL is restricted to the configured client SID, SYSTEM and Administrators. The server independently checks the impersonated client SID.
- The service accepts only a strict JSON envelope and a fixed operation allowlist. Requests have no caller-supplied paths or command strings.
- The audit log records timestamp, request ID, operation, status and caller SID, not collected payloads.
- Service logs/configuration are retained when uninstalling.
- The Windows named-pipe service must be validated on Windows. Linux tests cover only the platform-neutral protocol and allowlist.

## Validation

Run the targeted portable tests from project root:

```powershell
$env:PYTHONPATH = "$PWD\backend"
python -m pytest -q tests/test_privileged_forensics_core.py
```

Then perform the Windows service installation and validate both allowed operations before enabling any dashboard integration.
