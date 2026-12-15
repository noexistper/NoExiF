# NoExiF Stage 6.8 — Blockchain Audit Trust Backup & Recovery

## Scope

Stage 6.8 adds a signed backup format for the blockchain transaction audit trust bundle. The archive contains the signed audit-head sidecar, transaction registry and audit history, active public key, authorised key-rotation history, and the existing DPAPI-protected private-key blob. The raw Ed25519 private key is never exported in plaintext.

## API

- `POST /blockchain/audit-backups` creates a backup under `%LOCALAPPDATA%/NoExiF/TrustAnchor/backups/`.
- `GET /blockchain/audit-backups/{backup_id}/verify` verifies the archive's file hashes, Ed25519 manifest signature, key-rotation authorisation chain, signed audit head, and transaction audit chain. Verification is read-only.

## Recovery

The Python function `restore_blockchain_audit_backup(backup_path, anchor_root)` restores to a new, empty destination only. It validates the archive and DPAPI private-key/public-key match before writing, then verifies the restored audit chain. Existing trust files are never overwritten. If post-restore verification fails, files written by that restore attempt are removed.

## DPAPI limitation

The private key is backed up as its existing Windows DPAPI CurrentUser-protected blob. This supports recovery only where the original Windows user DPAPI context can decrypt it (normally the same Windows user profile on the same machine). It is not a portable cross-machine recovery key. Do not delete the original trust anchor after creating a backup. Cross-device disaster recovery requires a separately designed, user-controlled recovery mechanism; do not copy or export plaintext private keys.

## Safety notes

- Backup creation is refused unless the live transaction audit verifies.
- The backup manifest is signed by the active Ed25519 audit-head key.
- Archive entries are allowlisted; path traversal and unexpected entries are rejected.
- Restore refuses non-empty destinations.
- The backup archive is not a substitute for an independently stored, offline copy. Store copies in a secure location with access controls.
