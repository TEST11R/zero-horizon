#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Offline only: stage exact prior Terminal metadata after verifying BOTH the
signed legacy replica and separate current owner-approved native mount plan.
Never issue a grant, open a Vault session, write to the source, or start a host.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time

_spec = importlib.util.spec_from_file_location("legacy", Path(__file__).with_name("verify-phase8-legacy-replica.py"))
legacy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(legacy)

require, exact, digest, pin, uint = legacy.require, legacy.exact, legacy.digest, legacy.pin, legacy.uint
LANES = legacy.LANES

def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def separated(path, roots):
    legacy.path_parts(str(path))
    return all(path != root and root not in path.parents and path not in root.parents for root in roots)

def digest_array(value):
    require(type(value) is list and len(value) == 32 and all(type(n) is int and 0 <= n <= 255 for n in value))
    return bytes(value).hex()

def proposal(replica, raw, exported, root, mounts):
    """Pure deterministic edit proposal: no authority, no writes, no native reads."""
    manifest = legacy.strict_json(raw)
    origin = Path(manifest["origin_root"])
    require(separated(root, (replica, origin)))
    exact(mounts, LANES)
    fd = legacy.directory(replica)
    try:
        legacy.private_directory(fd)
        source = {name: legacy.read_pinned(fd, name, manifest["files"][name]) for name in legacy.ROOT_FILES}
    finally:
        os.close(fd)
    ids = legacy.strict_json(source["ids.json"])
    bridge = legacy.strict_json(source["bridge.json"])
    admin = legacy.strict_json(source["admin.json"])
    original_host = list(source["host-identity"])
    require(len(original_host) == 32 and ("host_identity" not in ids or ids["host_identity"] == original_host))
    ids["host_identity"] = original_host
    old = {"ship": bridge, "admin": admin["authority"], "commercial": bridge["commercial"],
           "radio": bridge["radio"], "vault": bridge["vault"]}
    seen_paths, seen_routes = set(), set()
    for lane, mount in mounts.items():
        exact(mount, ("connection", "pin"))
        path = Path(mount["connection"])
        legacy.path_parts(mount["connection"])
        require(str(path) == mount["connection"] and separated(path, (replica, origin, root))
                and path not in seen_paths)
        seen_paths.add(path)
        p = mount["pin"]
        exact(p, ("descriptor", "route_identity", "epoch", "policy_epoch"))
        digest_array(p["descriptor"])
        route = p["route_identity"]
        exact(route, ("building", "flat", "principal", "epoch", "policy_epoch"))
        previous = exported["lanes"][lane]["identity"]
        require(route["building"] == previous["building"] and route["flat"] == previous["flat"]
                and legacy.id16(route["principal"]) and uint(p["epoch"]) and uint(p["policy_epoch"])
                and p["epoch"] == route["epoch"] and p["policy_epoch"] == route["policy_epoch"]
                and p["epoch"] > previous["epoch"] and p["policy_epoch"] >= previous["policy_epoch"])
        pair = bytes(route["building"]), bytes(route["flat"])
        require(pair not in seen_routes)
        seen_routes.add(pair)
        old[lane]["connection"] = str(path)
        old[lane]["route"]["identity"] = route
    admin["sources"][0]["connection"] = bridge["commercial"]["connection"]
    admin["sources"][0]["route"]["identity"] = bridge["commercial"]["route"]["identity"]
    bridge["vault"]["key_path"] = str(root / "vault.key")
    source.update({"ids.json": encode(ids), "bridge.json": encode(bridge), "admin.json": encode(admin)})
    current = {"generation": exported["enrollment_generation"], **{
        k: list(bytes.fromhex(digest(source[k + ".json"]))) for k in ("ids", "bridge", "admin")},
        "vault_key": list(bytes.fromhex(digest(source["vault.key"]))),
        **{lane + "_store": mount["pin"] for lane, mount in mounts.items()}}
    return source, current

def source_tables(replica, raw):
    """Extract exact table names, IDs, revisions and column counts from signed legacy descriptors."""
    manifest = legacy.strict_json(raw)
    fd = legacy.directory(replica)
    try:
        legacy.private_directory(fd)
        result = {}
        for lane in LANES:
            path = legacy.lane_dir(lane) + "/connection"
            old = legacy.strict_json(legacy.read_pinned(fd, path, manifest["files"][path]))
            result[lane] = sorted(old["tables"], key=lambda t: t["id"])
        return result
    finally:
        os.close(fd)


def verify_plan(plan, exported, replica, root, raw, now):
    exact(plan, ("format", "source_manifest_sha256", "destination_root", "issued_ms", "expires_ms",
                 "mounts", "current", "ordinary", "tables", "vault_fence_sha256", "validator"))
    require(plan["format"] == "zh-terminal-native-stage-v1"
            and plan["source_manifest_sha256"] == exported["manifest_sha256"]
            and plan["destination_root"] == str(root)
            and uint(plan["issued_ms"]) and uint(plan["expires_ms"])
            and plan["issued_ms"] <= now < plan["expires_ms"] <= min(exported["expires_ms"], plan["issued_ms"] + 900000))
    source, current = proposal(replica, raw, exported, root, plan["mounts"])
    require(plan["current"] == current and plan["tables"] == source_tables(replica, raw))
    witness = plan["ordinary"]
    exact(witness, ("enrollment_generation", "ship", "admin", "commercial", "radio"))
    require(witness["enrollment_generation"] == current["generation"])
    for lane in ("ship", "admin", "commercial", "radio"):
        pins = witness[lane]
        data = exported["lanes"][lane]
        tables = {t["name"]: t for t in data["tables"]}
        require(type(pins) is list and len(pins) == len(tables))
        seen = set()
        for t in pins:
            exact(t, ("name", "generation", "schema_revision"))
            name = t["name"]
            require(name in tables and name not in seen and uint(t["generation"])
                    and t["generation"] >= data["source_version_floor"]
                    and uint(t["schema_revision"]) and t["schema_revision"] == tables[name]["revision"])
            seen.add(name)
    fence = encode({"source_manifest_sha256": exported["manifest_sha256"], "vault": exported["lanes"]["vault"],
                   "native_critical_mount": plan["mounts"]["vault"], "serving_authorized": False})
    require(pin(plan["vault_fence_sha256"]) and digest(fence) == plan["vault_fence_sha256"])
    exact(plan["validator"], ("path", "sha256"))
    validator = Path(plan["validator"]["path"])
    legacy.path_parts(plan["validator"]["path"])
    require(str(validator) == plan["validator"]["path"] and separated(validator, (replica, root))
            and pin(plan["validator"]["sha256"]))
    return source, fence

def check_descriptors(mounts):
    # Each canonical descriptor is separately owner-approved and private.
    # Use no-follow directory traversal and stable pinned read both before
    # staging and after canonical Rust parsing. No signer is opened.
    for mount in mounts.values():
        path = Path(mount["connection"])
        fd = legacy.directory(path.parent)
        try:
            legacy.private_directory(fd)
            legacy.read_pinned(fd, path.name, digest_array(mount["pin"]["descriptor"]))
        finally:
            os.close(fd)


def stage(replica, raw, sig, plan_raw, plan_sig, public, key_pin, root, *, now_ms=None):
    """Independent signatures are mandatory. Failed partial stages remain quarantined."""
    now = int(time.time() * 1000) if now_ms is None else now_ms
    exported = legacy.verify_replica(replica, raw, sig, public, key_pin, now_ms=now)
    legacy.verify_signature(plan_raw, plan_sig, public, key_pin)
    plan = legacy.strict_json(plan_raw)
    source, fence = verify_plan(plan, exported, replica, root, raw, now)
    check_descriptors(plan["mounts"])
    parent = legacy.directory(root.parent)
    try:
        legacy.private_directory(parent)
        # Existing destination is never modified or reused, even after refusal.
        os.mkdir(root.name, 0o700, dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)
    origin = legacy.strict_json(raw)["origin_root"]
    artifacts = dict(source, **{"legacy-vault-fence.json": fence, "native-stage-plan.json": plan_raw,
                               "native-stage-plan.sig": plan_sig, "legacy-source-manifest.json": raw,
                               "legacy-source-manifest.sig": sig})
    for name, value in artifacts.items():
        legacy.write_private_bytes(str(root / name), value, replica, origin)
    validator = plan["validator"]
    # Trusted approved executable copied into the private stage to avoid an
    # unpinned pathname substitution between hash verification and execution.
    binary = legacy.read_external(validator["path"], 64 << 20)
    require(digest(binary) == validator["sha256"])
    copied = root / "offline-validator"
    legacy.write_private_bytes(str(copied), binary, replica, origin)
    os.chmod(copied, 0o700)
    # CLI performs canonical Endpoint::read and all five descriptor checks.
    subprocess.run([str(copied), str(root), str(root / "native-stage-plan.json"), digest(plan_raw)],
                   check=True, timeout=30, env={}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Detect source mutation across the operation and reread each pinned file.
    end = int(time.time() * 1000) if now_ms is None else now_ms
    require(end < plan["expires_ms"])
    require(legacy.verify_replica(replica, raw, sig, public, key_pin, now_ms=end) == exported)
    check_descriptors(plan["mounts"])
    require(legacy.read_external(str(copied), 64 << 20) == binary)
    receipt = encode({"format": "zh-terminal-native-stage-result-v1", "source_manifest_sha256": exported["manifest_sha256"],
                      "destination_plan_sha256": digest(plan_raw), "serving_authorized": False,
                      "native_descriptor_validation": True, "native_session_qualification": False,
                      "vault_session_opened": False})
    legacy.write_private_bytes(str(root / "offline-stage-receipt.json"), receipt, replica, origin)
    return legacy.strict_json(receipt)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replica", "manifest", "signature", "destination-plan", "destination-signature", "destination"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        result = stage(Path(args.replica), legacy.read_external(args.manifest, legacy.MAX_FILE),
                       legacy.read_external(args.signature, 64),
                       legacy.read_external(args.destination_plan, legacy.MAX_FILE),
                       legacy.read_external(args.destination_signature, 64),
                       legacy.read_external(legacy.PUBLIC, 512), legacy.RAW_KEY, Path(args.destination))
        print(json.dumps(result, sort_keys=True))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError, UnicodeError):
        raise SystemExit("native stage refused; any partial destination remains quarantined") from None

if __name__ == "__main__":
    main()
