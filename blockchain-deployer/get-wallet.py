
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app import audit_trust_anchor


def main():
    wallet_file = (
        audit_trust_anchor._default_anchor_root()
        / "blockchain_wallet.dpapi"
    )

    if not wallet_file.is_file():
        raise RuntimeError("Protected wallet file not found.")

    encrypted = wallet_file.read_bytes()

    private_key = audit_trust_anchor._dpapi_transform(
        encrypted,
        protect=False
    ).decode("ascii")

    if len(private_key) != 66 or not private_key.startswith("0x"):
        raise RuntimeError("Decrypted wallet key has invalid format.")

    # Output only to the calling process, never to the terminal.
    sys.stdout.write(json.dumps({"privateKey": private_key}))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Wallet retrieval failed.", file=sys.stderr)
        sys.exit(1)
