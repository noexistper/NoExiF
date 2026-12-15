# NoExiF Stage 6.7 — Blockchain Audit-Key Lifecycle

## Included

- Controlled Ed25519 key rotation for the dedicated blockchain audit-head identity.
- A local keyring containing public keys and rotation authorisations.
- Each new public key is authorised by a signature from the previously active key.
- Historical signed audit-head envelopes remain verifiable after one or more rotations.
- Rotation is refused unless the existing transaction audit verifies successfully.
- Read-only key status and explicit rotation API endpoints.

## API

- `GET /trust-anchor/blockchain-key/status` — reports active key fingerprint, key presence, rotation count, and current audit verification.
- `POST /trust-anchor/blockchain-key/rotate` — rotates the key after successful audit verification.

## Files

- `blockchain_audit_head_private.dpapi` — active DPAPI-protected private key.
- `blockchain_audit_head_public.ed25519` — active public key.
- `blockchain_audit_head_keyring.json` — public-key history and old-key-signed rotation authorisations.

The keyring contains public material only. The active private key remains protected using Windows DPAPI CurrentUser scope.

## Important operational notes

- Do not manually delete, edit, or replace the keyring or key files.
- Keep a protected backup of the complete trust-anchor directory before performing a production rotation. A backup/restore workflow is not part of this Stage 6.7 patch.
- DPAPI-protected private-key material is tied to the Windows user context; moving it to another Windows account or machine may make it unusable.
- Key rotation does not recover a lost private key. If the active private key is missing, rotation fails closed.
- This local keyring preserves cryptographic continuity but is not an external/WORM trust service. An attacker able to replace the complete local trust store and all local audit files may still roll back the local trust boundary.

## Test coverage

The new tests cover one and multiple rotations, historical signature verification, new signatures under the rotated key, tampered rotation authorisations, and refusal to rotate when the audit is invalid.
