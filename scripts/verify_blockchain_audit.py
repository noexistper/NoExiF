"""Run an independent read-only NoExiF blockchain audit verification."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.blockchain_audit_verifier import verify_blockchain_audit_bundle  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only verification of NoExiF blockchain audit trust data.")
    parser.add_argument("--anchor-root", required=True, help="Path to the NoExiF TrustAnchor directory")
    parser.add_argument("--output", help="Optional path for a JSON verification report")
    args = parser.parse_args()
    report = verify_blockchain_audit_bundle(args.anchor_root)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        destination = Path(args.output).expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(destination.name + ".tmp")
        temporary.write_text(rendered, encoding="utf-8")
        temporary.replace(destination)
        report["report_path"] = str(destination)
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    print(rendered, end="")
    return 0 if report.get("valid") else 2


if __name__ == "__main__":
    raise SystemExit(main())
