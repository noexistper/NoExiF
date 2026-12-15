"""Read-only verifier and evidence exporter for the protected NoExiF audit trail."""
from __future__ import annotations
import argparse
import importlib.util
import json
import sys
from pathlib import Path

DEFAULT_MODULE = Path(r"C:\Program Files\NoExiF\PrivilegedService\app\privileged_forensics_service.py")


def load_service_module(path: Path):
    # The protected runtime stores the service module inside its own app package.
    # Add the package parent so `from app...` imports resolve when launched directly.
    package_parent = path.parent.parent
    if str(package_parent) not in sys.path:
        sys.path.insert(0, str(package_parent))
    spec = importlib.util.spec_from_file_location("noexif_protected_audit_module", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load protected service module: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify and export NoExiF privileged service audit evidence (read-only).")
    parser.add_argument("--module", type=Path, default=DEFAULT_MODULE, help="Protected service module path")
    parser.add_argument("--export", type=Path, help="New, non-existing directory for a read-only evidence copy")
    args = parser.parse_args()
    try:
        module = load_service_module(args.module)
        report = module.audit_integrity_report()
        result = {"verification": report}
        if args.export is not None:
            result["export"] = module.export_audit_evidence(args.export)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if report.get("valid") else 2
    except Exception as exc:
        print(json.dumps({"status": "UNAVAILABLE", "error_type": type(exc).__name__, "message": str(exc)}, indent=2))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
