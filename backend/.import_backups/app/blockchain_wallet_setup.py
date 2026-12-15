"""Securely import a dedicated testnet wallet key and protect it with Windows DPAPI."""
from __future__ import annotations

import getpass
import re
from pathlib import Path

from backend.app import audit_trust_anchor


def main() -> None:
    root = audit_trust_anchor._default_anchor_root()
    root.mkdir(parents=True, exist_ok=True)
    destination = root / "blockchain_wallet.dpapi"
    if destination.exists():
        answer = input("A protected blockchain wallet already exists. Replace it? Type REPLACE to continue: ")
        if answer != "REPLACE":
            print("Cancelled; existing wallet was not changed.")
            return
    key = getpass.getpass("Enter the PRIVATE KEY of a dedicated TESTNET-ONLY wallet (input hidden): ").strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", key):
        raise SystemExit("Invalid key format. Expected 0x followed by 64 hexadecimal characters.")
    protected = audit_trust_anchor._dpapi_transform(key.encode("ascii"), protect=True)
    audit_trust_anchor._atomic_write(destination, protected)
    print(f"Wallet key protected with Windows DPAPI: {destination}")
    print("Do not use a wallet holding real funds. The backend must run under this same Windows account.")


if __name__ == "__main__":
    main()
