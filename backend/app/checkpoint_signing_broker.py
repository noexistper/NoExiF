"""Windows-user checkpoint signing broker. Run only as the DPAPI key owner."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from datetime import datetime

from cryptography.hazmat.primitives import serialization

from app import audit_trust_anchor as anchor
from app import privileged_service_audit_anchor as service_audit_anchor

HOST = "127.0.0.1"
PORT = 8766
MAX_BODY = 16 * 1024
SERVICE_AUDIT_PATH = "/v1/anchor-privileged-service-audit"
_NONCES: dict[str, float] = {}
_NONCE_LOCK = threading.Lock()
_SERVICE_ANCHOR_LOCK = threading.RLock()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_existing_key():
    root = anchor._default_anchor_root()
    private_path = root / "private_key.dpapi"
    public_path = root / "public_key.ed25519"
    if not private_path.is_file() or not public_path.is_file():
        raise RuntimeError("Existing checkpoint signing identity is incomplete; refusing to create or replace a key.")
    raw = anchor._dpapi_transform(private_path.read_bytes(), protect=False)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(raw)
    public_raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if not hmac.compare_digest(public_raw, public_path.read_bytes()):
        raise RuntimeError("Existing checkpoint public key does not match the DPAPI-protected private key.")
    return root, key, public_raw


def _allowed_case_root() -> Path:
    configured = os.environ.get("NOEXIF_CASES_ROOT")
    if configured:
        return Path(configured).resolve(strict=True)
    return Path(__file__).resolve().parents[2] / "cases"


class Handler(BaseHTTPRequestHandler):
    server_version = "NoExiFCheckpointBroker/1.0"

    def log_message(self, fmt, *args):
        # Avoid logging investigator/case payloads or authentication material.
        sys.stderr.write("NoExiF checkpoint broker: " + (fmt % args) + "\n")

    def _reply(self, code, payload):
        data = _canonical(payload)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path not in ("/v1/sign-checkpoint", SERVICE_AUDIT_PATH):
            return self._reply(404, {"status": "REJECTED"})
        try:
            if self.client_address[0] not in ("127.0.0.1", "::1"):
                return self._reply(403, {"status": "REJECTED"})
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_BODY:
                return self._reply(413, {"status": "REJECTED"})
            envelope = json.loads(self.rfile.read(length).decode("utf-8"))
            body, supplied_mac = envelope["body"], envelope["hmac"]
            if not isinstance(body, dict) or not isinstance(supplied_mac, str):
                raise ValueError("Invalid request envelope.")
            if self.path == SERVICE_AUDIT_PATH:
                token_file = os.environ.get("NOEXIF_SERVICE_AUDIT_BRIDGE_TOKEN_FILE")
                if not token_file:
                    raise RuntimeError("Service-audit bridge token file is not configured.")
                token = Path(token_file).read_bytes().strip()
            else:
                token_file = os.environ.get("NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE")
                if not token_file:
                    raise RuntimeError("Bridge token file is not configured.")
                token = Path(token_file).read_bytes().strip()
            if len(token) < 32:
                raise RuntimeError("Bridge token is invalid.")
            expected_mac = hmac.new(token, _canonical(body), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_mac, supplied_mac):
                return self._reply(401, {"status": "REJECTED"})
            now = int(time.time())
            if abs(now - int(body.get("timestamp", 0))) > 30:
                return self._reply(401, {"status": "REJECTED"})
            request_id = body.get("request_id")
            if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                return self._reply(400, {"status": "REJECTED"})
            # Bound replay cache and reject duplicate signed requests.
            with _NONCE_LOCK:
                for key, expiry in list(_NONCES.items()):
                    if expiry < time.time():
                        _NONCES.pop(key, None)
                if request_id in _NONCES:
                    return self._reply(409, {"status": "REJECTED"})
                _NONCES[request_id] = time.time() + 60

            if self.path == SERVICE_AUDIT_PATH:
                program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
                audit_root = Path(os.environ.get("NOEXIF_PRIVILEGED_AUDIT_ROOT", str(program_data / "NoExiF" / "PrivilegedForensics"))).resolve(strict=True)
                expected_root = (program_data / "NoExiF" / "PrivilegedForensics").resolve(strict=False)
                if audit_root != expected_root:
                    return self._reply(403, {"status": "REJECTED"})
                state_root = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / "NoExiF" / "PrivilegedServiceAuditAnchor"
                _, private_key, public_raw = _load_existing_key()
                with _SERVICE_ANCHOR_LOCK:
                    result = service_audit_anchor.advance_anchor(
                        audit_path=audit_root / "service_audit.jsonl",
                        head_path=audit_root / "service_audit.head.json",
                        state_path=state_root / "anchor_state.json",
                        receipt_path=state_root / "latest_signed_anchor.json",
                        private_key=private_key,
                        public_raw=public_raw,
                    )
                return self._reply(200, {"status": "ANCHORED", "result": result})

            case_dir = Path(body["case_dir"]).resolve(strict=True)
            cases_root = _allowed_case_root()
            if not case_dir.is_relative_to(cases_root) or not case_dir.is_dir():
                return self._reply(403, {"status": "REJECTED"})
            investigator = body.get("investigator")
            checkpoint_id = body.get("checkpoint_id")
            created_at = body.get("created_at")
            if not isinstance(investigator, str) or not investigator.strip() or len(investigator) > 200:
                return self._reply(400, {"status": "REJECTED"})
            if not isinstance(checkpoint_id, str) or not re.fullmatch(r"ACP-[A-F0-9]{16}", checkpoint_id):
                return self._reply(400, {"status": "REJECTED"})
            if not isinstance(created_at, str) or len(created_at) > 64:
                return self._reply(400, {"status": "REJECTED"})
            datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            state = anchor._read_case_state(case_dir)
            root, private_key, public_raw = _load_existing_key()
            payload = {
                "format": "NOEXIF_AUDIT_CHECKPOINT",
                "version": anchor.VERSION,
                "checkpoint_id": checkpoint_id,
                "created_at": created_at,
                "investigator": investigator.strip(),
                **state,
            }
            signature = private_key.sign(_canonical(payload))
            return self._reply(200, {
                "status": "SIGNED",
                "payload": payload,
                "signature_algorithm": "Ed25519",
                "public_key_sha256": hashlib.sha256(public_raw).hexdigest(),
                "signature": signature.hex(),
                "public_key": public_raw.hex(),
            })
        except Exception as error:
            # No sensitive path, key, or payload details are returned to clients.
            self.log_error("Signing request failed: %s", type(error).__name__)
            return self._reply(400, {"status": "REJECTED", "error": "Signing request failed validation."})


def main():
    _load_existing_key()  # Fail before listening; never initialise a new identity.
    _allowed_case_root()
    token_file = os.environ.get("NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE")
    if not token_file or not Path(token_file).is_file():
        raise RuntimeError("Set NOEXIF_CHECKPOINT_BRIDGE_TOKEN_FILE to the ACL-protected shared token file.")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    print(f"NoExiF checkpoint signing broker listening on {HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
