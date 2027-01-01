#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Extract exact five-lane legacy replica from a separately witnessed frozen copy.
Never open the installed origin, create/confer a signature, serve or migrate.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import uuid

_spec = importlib.util.spec_from_file_location(
    "legacy", Path(__file__).with_name("verify-phase8-legacy-replica.py"))
L = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(L)

ORIGIN = Path("/var/lib/zero-horizon/terminal-v4")
CAPTURE_SUBDIR = Path("zero-horizon/terminal-v4")
CATEGORIES = ("ships", "pilots", "servers", "enrollment_state",
              "vault_bindings", "audit_history")
PILOT_ROLES = {"MASTER", "MASTER:HUMAN", "MASTER:AI", "CREW", "CREW:HUMAN",
               "CREW:AI", "PILOT", "PILOT:HUMAN", "PILOT:AI"}
ENROLLMENT_KINDS = {
    "TICKET_V1", "GENERATION_V1", "CLAIM_V1", "REVOKE_TICKET_V1",
    "REVOKE_GENERATION_V1", "PHASE8_IDENTITY_V1", "INSTALL_TOKEN_V1",
    "INSTALL_CLAIM_V1", "PHASE8_TOKEN_V1", "GRANT_V1", "DELEGATION_V1",
    "ACCESS_INTENT_V1", "MCP_CHALLENGE_V1", "MCP_SESSION_V1", "CONNECTOR_GRANT_V1",
}
SHIP_AUDIT_KINDS = {"SHIP_EVENT_V1", "AGENT_EVENT_V1", "AGENT_AUDIT_FLOOR_V1",
                    "CONNECTOR_LOG_V1"}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def disjoint(path, *others):
    L.path_parts(str(path))
    return all(path != p and p not in path.parents and path not in p.parents
               for p in others)


def nonzero_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except (ValueError, AttributeError, TypeError):
        return False


def body(raw):
    value = L.strict_json(raw.encode("utf-8"))
    L.require(type(value) is dict)
    return value


def row_categories(lane, table, row):
    """Classify only documented record kinds; preserve every other row unchanged."""
    if table == "records":
        return ()
    values = row["values"]
    L.require(len(values) == 6)
    key, owner, third, fourth, state = (v["Text"] for v in values[:5])
    if lane == "ship":
        # Membership rows use user/role/state, unlike typed operational rows.
        if nonzero_uuid(key) and nonzero_uuid(owner) and nonzero_uuid(third) and fourth in PILOT_ROLES:
            L.require(state in ("ACTIVE", "REVOKED"))
            return ("pilots",)
        if key in ("@authority-fence-v1", "@operating-policy-v1"):
            return ("ships",)
        if fourth in ENROLLMENT_KINDS:
            return ("enrollment_state",)
        if fourth in SHIP_AUDIT_KINDS:
            return ("audit_history",)
        if fourth == "SERVER_DETAILS_V1" or fourth == "SERVER_TRANSFER_V1":
            return ("servers",)
        if fourth == "RESOURCE_V1":
            resource = body(third)
            record = resource.get("record")
            L.require(type(record) is dict and type(record.get("resource_type")) is dict)
            if record["resource_type"].get("id") == "server":
                return ("servers",)
        if fourth == "CONNECTOR_V1":
            connector = body(third)
            L.require("secret_ref_id" in connector)
            ref = connector["secret_ref_id"]
            if ref is not None:
                L.require(nonzero_uuid(ref))
                return ("vault_bindings",)
    elif lane == "admin":
        # Commercial rows put record kind in column 2, body in column 3.
        if third == "SHIP_DIRECTORY":
            return ("ships",)
        if third == "PILOT_SHIP_MEMBERSHIP":
            return ("pilots",)
        if third == "ADMIN_GRANT":
            return ("enrollment_state",)
        if third in ("ADMIN_GRANT_EVENT", "AUDIT_RECORD", "AUDIT_SOURCE"):
            return ("audit_history",)
    return ()


def category_evidence(exported):
    rows = {name: [] for name in CATEGORIES}
    unclassified = 0
    ordinary_count = 0
    for lane in ("ship", "admin", "commercial", "radio"):
        for table in exported["lanes"][lane]["tables"]:
            for row in table["rows"]:
                ordinary_count += 1
                categories = row_categories(lane, table["name"], row)
                if not categories:
                    unclassified += 1
                for name in categories:
                    # Include exact lane, table identity, schema, full row ID/version
                    # and typed values. The receipt contains only digest and count.
                    rows[name].append({
                        "lane": lane, "table": table["name"], "table_id": table["id"],
                        "schema_revision": table["revision"], "row": row,
                    })
    result = {}
    for name in CATEGORIES:
        members = sorted(rows[name], key=lambda r: (
            r["lane"], r["table_id"], r["row"]["id"]))
        digest = hashlib.sha256(b"ZH-legacy-category-content-v1\0" +
                                name.encode("ascii") + b"\0" + encode(members)).hexdigest()
        result[name] = {"record_count": len(members), "sha256": digest}
    return {"categories": result, "ordinary_record_count": ordinary_count,
            "unclassified_ordinary_records": unclassified,
            "vault_fence_only": exported["lanes"]["vault"]["fence_only"],
            "active_vault_credential_qualified": False}


def write_member(root, name, data):
    parts = name.split("/")
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError:
                pass
            child = os.open(part, L.DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            L.private_directory(fd)
        raw = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                      os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
        with os.fdopen(raw, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.fsync(fd)
    finally:
        os.close(fd)


def extract(captured, destination, raw, signature, public, key_pin,
            *, expected_origin=ORIGIN, now_ms=None):
    captured, destination = Path(captured), Path(destination)
    source = captured / CAPTURE_SUBDIR
    L.require(disjoint(captured, expected_origin, destination))
    L.require(disjoint(destination, expected_origin, captured))
    capture_fd = L.directory(captured)
    try:
        L.private_directory(capture_fd)
    finally:
        os.close(capture_fd)
    manifest = L.strict_json(raw)
    L.require(manifest.get("origin_root") == str(expected_origin))
    # A digest-matching online copy is not quiescence. The existing independent
    # owner signature must authenticate the exact private frozen source first.
    original = L.verify_replica(source, raw, signature, public, key_pin, now_ms=now_ms)
    evidence = category_evidence(original)
    parent = L.directory(destination.parent)
    try:
        L.private_directory(parent)
        os.mkdir(destination.name, 0o700, dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)
    src = L.directory(source)
    dst = L.directory(destination)
    try:
        L.private_directory(src)
        L.private_directory(dst)
        for name in sorted(L.required_files()):
            # Exact sealed signed bytes; key material is copied only because
            # this is required by existing custody contract, never returned.
            write_member(dst, name, L.read_pinned(src, name, manifest["files"][name]))
    finally:
        os.close(src)
        os.close(dst)
    # No successful partial receipt; a failed destination is quarantined.
    after = L.verify_replica(source, raw, signature, public, key_pin, now_ms=now_ms)
    copied = L.verify_replica(destination, raw, signature, public, key_pin, now_ms=now_ms)
    L.require(original == after == copied and category_evidence(copied) == evidence)
    return {"format": "zh-phase8-copied-legacy-category-evidence-v1",
            "source_manifest_sha256": L.digest(raw), "exact_members": len(L.required_files()),
            "enrollment_generation": copied["enrollment_generation"],
            **evidence, "destination_native_measured": False,
            "serving_authorized": False, "activation_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "manifest", "manifest-sha256", "signature", "destination", "receipt"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        capture, destination, receipt = map(Path, (args.capture, args.destination, args.receipt))
        L.require(disjoint(receipt, capture, destination, ORIGIN))
        raw = L.read_external(args.manifest, L.MAX_FILE)
        L.require(L.pin(args.manifest_sha256) and L.digest(raw) == args.manifest_sha256)
        signature = L.read_external(args.signature, 64)
        public = L.read_external(L.PUBLIC, 4096)
        report = extract(capture, destination, raw, signature, public, L.RAW_KEY)
        L.write_private_bytes(receipt, encode(report), destination, ORIGIN)
        print(json.dumps({"status": "copied-source-only", "exact_members": report["exact_members"],
                          "source_manifest_sha256": report["source_manifest_sha256"],
                          "destination_native_measured": False, "activation_authorized": False}))
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, subprocess.SubprocessError):
        # Never print customer values, key paths, exceptions or partial receipt.
        raise SystemExit("legacy copied-source extraction refused")


if __name__ == "__main__":
    main()
