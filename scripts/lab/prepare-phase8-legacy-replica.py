#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Prepare only unsigned, exact manifest bytes for the independently authorized
lab signer. The replica must have been captured under external quiescence.
This never signs, exports native data, or touches live services.
"""
import argparse
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("legacy_replica", Path(__file__).with_name("verify-phase8-legacy-replica.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--replica", required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--generation", required=True, type=int)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--ttl-seconds", type=int, default=900)
    args = parser.parse_args()
    try:
        raw, counts = m.prepare_unsigned_manifest(args.replica, args.origin, args.generation,
                                                  ttl_seconds=args.ttl_seconds)
        m.write_private_bytes(args.manifest, raw, args.replica, args.origin)
        print(json.dumps({"status": "unsigned-manifest", "manifest_sha256": m.digest(raw),
                          "row_counts": counts, "signature_required": True, "serving_authorized": False}, sort_keys=True))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, UnicodeError):
        raise SystemExit("legacy replica manifest refused") from None


if __name__ == "__main__":
    main()
