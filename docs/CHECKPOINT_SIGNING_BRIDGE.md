# NoExiF checkpoint-signing bridge (Stage 6.14)

## Purpose and key handling

The existing `private_key.dpapi` remains in the Windows profile that created it. The broker decrypts it with DPAPI CurrentUser under that account and signs the existing canonical checkpoint payload. The FastAPI process receives only the payload, Ed25519 signature and public key. The API verifies the signature and compares the returned public key byte-for-byte with its already-pinned `public_key.ed25519` before writing a checkpoint. No private key is exported, copied, regenerated or rotated.

The broker listens only on `127.0.0.1:8766`. Requests use HMAC-SHA256, a 30-second timestamp window, unique request IDs and a bounded replay cache. The broker validates the case path is under the configured cases directory and independently re-reads and validates the audit chain and evidence registry before signing. Broker startup fails if the original private/public key pair is absent or mismatched.

The shared HMAC token is a local authentication secret protected by Windows file ACLs. This bridge is intended for the two named Windows accounts on the same machine; it is not a remote signing service and must not be exposed through a firewall, reverse proxy, Tailscale, or public interface. Any process running as the `noexi` account can read the client token and request signatures, so that account remains within the signing trust boundary.

## One-time setup (run from the `daudt` Windows account)

1. Confirm the original key exists at `%LOCALAPPDATA%\NoExiF\TrustAnchor\private_key.dpapi` and its matching `public_key.ed25519` exists. Do not copy either file.
2. Open PowerShell as `daudt` with administrative privileges.
3. From the project root run:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\checkpoint_signing_bridge\Setup-CheckpointBridgeToken.ps1 -ClientAccount 'NOEXI19TPER\noexi'
   ```

   If the actual Windows account authority differs, replace the account string with the exact `whoami` output from the `noexi` session. The script creates a random token under `%ProgramData%\NoExiF\CheckpointSigning` and applies a restrictive ACL for SYSTEM, Administrators, the broker account and the specified client account.
4. While still signed in as `daudt`, start `scripts\checkpoint_signing_bridge\START_CHECKPOINT_BROKER_AS_DAUDT.bat`. Keep its window open. It will refuse to start if the original key is missing or cannot be decrypted.
5. Sign in as `noexi` and start NoExiF with `START_NOEXIF.bat`. The launcher selects broker mode and passes the ACL-protected token path to the backend.
6. Create a test checkpoint for a non-critical test case. Verify it using the existing `/cases/{case_number}/audit/verify` endpoint. Confirm the result is `VALID` before using the bridge for operational cases.

## Failure behaviour

If the broker is stopped, the token is unavailable, the key cannot be decrypted, the broker's public key differs from the pinned public key, the case state changes between API validation and broker validation, or signature verification fails, checkpoint creation fails closed. Existing checkpoint verification remains local and uses the existing public key. The old direct-signing path remains available only when `NOEXIF_CHECKPOINT_SIGNING_MODE` is not set to `broker`; do not unset broker mode in the standard `noexi` launcher to work around a broker failure.

## Test boundary

Automated tests can verify payload construction, signature compatibility and API-side rejection of mismatched signatures without Windows DPAPI. Actual DPAPI CurrentUser decryption, Windows account ACL enforcement, process identity and end-to-end signing must be validated on the target Windows machine using the steps above. This change does not claim those OS-level checks have run in a non-Windows test environment.
