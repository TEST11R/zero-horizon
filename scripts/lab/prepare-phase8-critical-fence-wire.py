#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Prepare only the exact unsigned native critical-fence source wire from an
externally witnessed, freshly signed legacy replica. Never call the ordinary
Vault importer or issue a credential, active descriptor, signature or grant.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess

_spec = importlib.util.spec_from_file_location(
    "critical_verifier", Path(__file__).with_name("verify-phase8-critical-fence.py"))
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
L = C.L


def prepare(replica, raw, signature, public, key_pin, stage_epoch, *, now_ms=None):
    exported = L.verify_replica(replica, raw, signature, public, key_pin, now_ms=now_ms)
    origin, floor, tables, _ = C.source_contract(replica, raw, exported)
    L.require(L.uint(stage_epoch) and stage_epoch > origin["epoch"])
    lane = exported["lanes"]["vault"]
    L.require(lane["fence_only"] is True and lane["row_count"] == 1)
    fence = lane["fence"]
    # Native stage wire is only a signed-source quarantine input. Never
    # extend L.encode_wire's explicit ordinary-lane whitelist.
    out = bytearray(b"SSDBLX\x01\x00")
    out.extend(bytes.fromhex(origin["building"]))
    out.extend(bytes.fromhex(origin["flat"]))
    out.extend(struct.pack(">QQQ", origin["epoch"], stage_epoch, floor))
    out.extend(bytes.fromhex(exported["manifest_sha256"]))
    out.extend(struct.pack(">QH", exported["expires_ms"], 2))
    for table in sorted(tables, key=lambda t: t["id"]):
        if table["name"] == "records":
            columns = ("text", "integer")
            rows = []
        elif table["name"] == "vault-v1":
            columns = tuple(L.ROW_SCHEMA)
            rows = [fence]
        else:
            raise ValueError("critical source refused")
        L.require(table["columns"] == len(columns) and table["row_count"] == len(rows))
        out.extend(struct.pack(">QQB", table["id"], table["revision"], len(columns)))
        out.extend(bytes({"text": 1, "!text": 0x81, "integer": 2}[col] for col in columns))
        out.extend(struct.pack(">H", len(rows)))
        for row in rows:
            out.extend(struct.pack(">QQ", row["id"], row["version"]))
            for column, cell in zip(columns, row["values"]):
                if column == "integer":
                    out.extend(struct.pack(">q", cell["Integer"]))
                else:
                    encoded = cell["Text"].encode("utf-8")
                    out.extend(struct.pack(">I", len(encoded)))
                    out.extend(encoded)
    L.require(len(out) <= 8 << 20)
    # No optional output of source records or credentials. Reverify exact
    # signed source and expiry before delivering the proposal.
    final = L.verify_replica(replica, raw, signature, public, key_pin, now_ms=now_ms)
    L.require(final == exported)
    return bytes(out), {
        "format": "zh-critical-fence-unsigned-source-wire-v1",
        "source_manifest_sha256": exported["manifest_sha256"],
        "wire_sha256": L.digest(bytes(out)),
        "source_generation_floor": floor,
        "source_epoch": origin["epoch"],
        "stage_epoch": stage_epoch,
        "normal_credential_rows": 0,
        "fence_rows": 1,
        "signature_required": True,
        "serving_authorized": False,
        "activation_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replica", "manifest", "manifest-sha256", "signature", "wire-output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--stage-epoch", required=True, type=int)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        raw = L.read_external(args.manifest, L.MAX_FILE)
        L.require(L.pin(args.manifest_sha256) and L.digest(raw) == args.manifest_sha256)
        signature = L.read_external(args.signature, 64)
        public = L.read_external(L.PUBLIC, 4096)
        replica = Path(args.replica)
        wire, receipt = prepare(replica, raw, signature, public, L.RAW_KEY, args.stage_epoch)
        origin = L.strict_json(raw)["origin_root"]
        L.write_private_bytes(args.wire_output, wire, replica, origin)
        print(json.dumps(receipt, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, OverflowError, subprocess.SubprocessError):
        raise SystemExit("critical unsigned source wire refused") from None


if __name__ == "__main__":
    main()
