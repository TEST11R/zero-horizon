#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Verify canonical non-serving legacy Critical fence quarantine readback against
an independently signed legacy replica and separately current external pins.
No connection descriptor, credential, key, release or activation authority.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time

_spec = importlib.util.spec_from_file_location("stage", Path(__file__).with_name("stage-phase8-legacy-native-config.py"))
stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stage)
L = stage.legacy

READBACK_KEYS = ("format", "serving_authorized", "source_scope", "scope",
                 "source_generation_floor", "snapshot_generation", "tables", "fence",
                 "normal_credential_rows", "source_digest", "quarantine_commitment",
                 "registry_scope", "registry_policy_epoch", "quarantine_receipt_checkpoint",
                 "current_registry_checkpoint", "request_id", "readback_owner_id", "readback_expires_ms", "proof_digest")
# Exact independent native custody observations, not reconstructed from the
# readback under review. A separately pinned expected request also binds the
# caller's nonce; the canonical proof digest is validated against its encoding.
PIN_FIELDS = ("source_digest", "scope", "snapshot_generation", "quarantine_commitment",
              "registry_scope", "policy_epoch", "receipt_checkpoint",
              "current_registry_checkpoint", "request_id", "readback_owner_id", "readback_expires_ms")
PIN_TO_READBACK = {"policy_epoch":"registry_policy_epoch", "receipt_checkpoint":"quarantine_receipt_checkpoint"}

def hexid(value, size):
    L.require(type(value) is str and len(value) == size * 2
              and all(c in "0123456789abcdef" for c in value)
              and any(c != "0" for c in value))
    return bytes.fromhex(value)

def scope(value):
    L.exact(value, ("building", "flat", "epoch"))
    hexid(value["building"], 16)
    hexid(value["flat"], 16)
    L.require(L.uint(value["epoch"]))
    return value

def identity(value):
    L.exact(value, ("building", "flat"))
    hexid(value["building"], 16)
    hexid(value["flat"], 16)
    return value

def checkpoint(value):
    L.exact(value, ("scope", "sequence", "hash"))
    L.exact(value["scope"], ("ledger", "target"))
    identity(value["scope"]["ledger"])
    identity(value["scope"]["target"])
    L.require(L.uint(value["sequence"]))
    hexid(value["hash"], 32)
    return value

def u64(value):
    L.require(L.uint(value))
    return value.to_bytes(8, "big")

def nonnegative(value):
    return type(value) is int and 0 <= value < 1 << 64

def source_contract(replica, raw, exported):
    v = exported["lanes"]["vault"]
    L.require(v["fence_only"] is True and v["row_count"] == 1)
    fence = v["fence"]
    L.require(type(fence["id"]) is int and fence["id"] == 1
              and type(fence["version"]) is int and fence["version"] == 1)
    values = fence["values"]
    ship = values[1]["Text"]
    L.require(type(ship) is str and 0 < len(ship) <= 128 and ship.isascii()
              and all(0x21 <= ord(c) <= 0x7e for c in ship))
    tabs = {t["name"]:t for t in stage.source_tables(replica, raw)["vault"]}
    L.exact(tabs, ("records", "vault-v1"))
    L.require(tabs["records"]["columns"] == 2 and tabs["vault-v1"]["columns"] == 6
              and tabs["vault-v1"]["revision"] == v["schema_revision"])
    tables = [dict(tabs["records"], row_count=0), dict(tabs["vault-v1"], row_count=1)]
    floor = max(fence["version"], *(t["revision"] for t in tables))
    identity = v["identity"]
    origin = {"building": bytes(identity["building"]).hex(), "flat": bytes(identity["flat"]).hex(),
              "epoch": identity["epoch"]}
    fence_info = {"row_id": fence["id"], "row_version": fence["version"],
                  "next_row": int(values[3]["Text"]), "fence_generation": values[5]["Integer"],
                  "ship_sha256": L.digest(ship.encode("ascii"))}
    return origin, floor, tables, fence_info

def validate_readback(value):
    L.exact(value, READBACK_KEYS)
    L.require(value["format"] == "ssdb-critical-fence-readback-v1"
              and value["serving_authorized"] is False
              and type(value["normal_credential_rows"]) is int and value["normal_credential_rows"] == 0
              and L.uint(value["source_generation_floor"]) and L.uint(value["snapshot_generation"])
              and L.uint(value["registry_policy_epoch"]))
    for k in ("source_scope", "scope", "registry_scope"):
        scope(value[k])
    for k in ("source_digest", "quarantine_commitment", "proof_digest"):
        hexid(value[k], 32)
    hexid(value["request_id"], 16)
    hexid(value["readback_owner_id"], 16)
    L.require(L.uint(value["readback_expires_ms"]))
    for k in ("quarantine_receipt_checkpoint", "current_registry_checkpoint"):
        checkpoint(value[k])
    r, current = value["quarantine_receipt_checkpoint"], value["current_registry_checkpoint"]
    registry_identity = {k:value["registry_scope"][k] for k in ("building","flat")}
    L.require(current["scope"] == r["scope"] == {"ledger":registry_identity,"target":registry_identity}
              and current["sequence"] >= r["sequence"]
              and (current["sequence"] != r["sequence"] or current["hash"] == r["hash"]))
    src, dst, registry = value["source_scope"], value["scope"], value["registry_scope"]
    L.require(src["building"] == dst["building"] == registry["building"]
              and src["flat"] == dst["flat"] and dst["epoch"] > src["epoch"]
              and registry["flat"] != dst["flat"]
              and value["snapshot_generation"] == value["source_generation_floor"])
    tables = value["tables"]
    L.require(type(tables) is list and len(tables) == 2)
    for table, name, columns, rows in zip(tables, ("records", "vault-v1"), (2,6), (0,1)):
        L.exact(table, ("name", "id", "columns", "revision", "row_count"))
        L.require(table["name"] == name and L.uint(table["id"]) and L.uint(table["revision"])
                  and nonnegative(table["columns"]) and table["columns"] == columns
                  and nonnegative(table["row_count"]) and table["row_count"] == rows)
    L.require(tables[0]["id"] != tables[1]["id"])
    fence = value["fence"]
    L.exact(fence, ("row_id", "row_version", "next_row", "fence_generation", "ship_sha256"))
    L.require(L.uint(fence["row_id"]) and fence["row_id"] == 1
              and L.uint(fence["row_version"]) and fence["row_version"] == 1
              and L.uint(fence["next_row"]) and fence["next_row"] >= 2 and L.uint(fence["fence_generation"]))
    hexid(fence["ship_sha256"], 32)
    L.require(value["source_generation_floor"] == max(fence["row_version"], *(t["revision"] for t in tables)))

def proof_digest(value):
    """Exact canonical native proof-only request transcript, not a signature."""
    h = hashlib.sha256(b"ssdb/v1/legacy-critical-fence-proof-only-readback")
    for key in ("registry_scope", "scope"):
        s = value[key]
        h.update(hexid(s["building"],16))
        h.update(hexid(s["flat"],16))
        h.update(u64(s["epoch"]))
    h.update(hexid(value["readback_owner_id"],16))
    h.update(hexid(value["quarantine_commitment"],32))
    h.update(u64(value["registry_policy_epoch"]))
    current = value["current_registry_checkpoint"]
    for key in ("ledger","target"):
        h.update(hexid(current["scope"][key]["building"],16))
        h.update(hexid(current["scope"][key]["flat"],16))
    h.update(u64(current["sequence"]))
    h.update(hexid(current["hash"],32))
    h.update(hexid(value["request_id"],16))
    h.update(u64(value["readback_expires_ms"]))
    return h.hexdigest()

def verify(replica, source_raw, source_sig, public, key_pin, readback_raw, readback_pin,
           current_raw, current_pin, *, now_ms=None):
    now = int(time.time()*1000) if now_ms is None else now_ms
    L.require(L.pin(readback_pin) and L.pin(current_pin)
              and L.digest(readback_raw) == readback_pin and L.digest(current_raw) == current_pin)
    exported = L.verify_replica(replica, source_raw, source_sig, public, key_pin, now_ms=now)
    actual = L.strict_json(readback_raw)
    validate_readback(actual)
    # Independent expected checkpoint/commitment/scope and current request
    # pins are supplied by external custody, never copied from this proof.
    current = L.strict_json(current_raw)
    L.exact(current, ("format", "issued_ms", "expires_ms", *PIN_FIELDS))
    L.require(current["format"] == "zh-critical-fence-current-pins-v1"
              and L.uint(current["issued_ms"]) and L.uint(current["expires_ms"])
              and current["issued_ms"] <= now < current["expires_ms"] <= min(exported["expires_ms"], current["issued_ms"]+900000, actual["readback_expires_ms"])
              and now < actual["readback_expires_ms"] <= min(exported["expires_ms"],current["issued_ms"]+30000,now+30000))
    for field in PIN_FIELDS:
        L.require(stage.encode(current[field]) == stage.encode(actual[PIN_TO_READBACK.get(field,field)]))
    origin, floor, tables, fence = source_contract(replica, source_raw, exported)
    L.require(actual["source_scope"] == origin
              and actual["source_digest"] == exported["manifest_sha256"]
              and actual["source_generation_floor"] == floor
              and actual["tables"] == tables and actual["fence"] == fence)
    # Canonical proof digest verified using exact native format encoding.
    L.require(actual["proof_digest"] == proof_digest(actual))
    L.require(L.verify_replica(replica, source_raw, source_sig, public, key_pin, now_ms=now) == exported)
    return {
        "format": "zh-terminal-critical-fence-custody-v1",
        "source_manifest_sha256": exported["manifest_sha256"],
        "readback_sha256": readback_pin,
        "current_pins_sha256": current_pin,
        "readback": actual,
        "native_quarantine_metadata_verified": True,
        "active_vault_descriptor_present": False,
        "credential_access_authorized": False,
        "serving_authorized": False,
        "activation_authorized": False,
    }

def pinned_doc(path, expected):
    L.path_parts(str(path))
    fd = L.directory(path.parent)
    try:
        L.private_directory(fd)
        return L.read_pinned(fd, path.name, expected)
    finally:
        os.close(fd)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replica", "manifest", "signature", "readback", "readback-sha256",
                 "current-pins", "current-pins-sha256", "output"):
        parser.add_argument("--"+name, required=True)
    args = parser.parse_args()
    try:
        replica = Path(args.replica)
        readback = Path(args.readback)
        current = Path(args.current_pins)
        output = Path(args.output)
        raw = L.read_external(args.manifest, L.MAX_FILE)
        sig = L.read_external(args.signature, 64)
        origin = Path(L.strict_json(raw)["origin_root"])
        L.require(len({readback,current,output}) == 3
                  and all(stage.separated(p,(replica,origin)) for p in (readback,current,output)))
        actual_raw = pinned_doc(readback,args.readback_sha256)
        current_raw = pinned_doc(current,args.current_pins_sha256)
        result = verify(replica,raw,sig,L.read_external(L.PUBLIC,512),L.RAW_KEY,
                        actual_raw,args.readback_sha256,current_raw,args.current_pins_sha256)
        L.require(actual_raw == pinned_doc(readback,args.readback_sha256)
                  and current_raw == pinned_doc(current,args.current_pins_sha256)
                  and int(time.time()*1000) < L.strict_json(current_raw)["expires_ms"])
        L.write_private_bytes(str(output),stage.encode(result),replica,str(origin))
        print(json.dumps({"status":"verified-non-serving-critical-custody",
                          "receipt_sha256":L.digest(stage.encode(result)),
                          "serving_authorized":False,"activation_authorized":False},sort_keys=True))
    except (ValueError,KeyError,TypeError,AttributeError,OSError,subprocess.SubprocessError,UnicodeError):
        raise SystemExit("critical fence evidence refused") from None

if __name__ == "__main__":
    main()
