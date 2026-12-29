#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Prepare an UNSIGNED native-stage plan from separately pinned current mount,
witness, and actual native readback inputs. No stage, signing, grants, Vault
session, or serving authority. The final stage still requires independent
owner approval of the complete plan.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time

_spec = importlib.util.spec_from_file_location("native_stage", Path(__file__).with_name("stage-phase8-legacy-native-config.py"))
stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stage)
L = stage.legacy
ORDINARY = ("ship", "admin", "commercial", "radio")

def pinned_doc(path, expected):
    L.path_parts(str(path))
    fd = L.directory(path.parent)
    try:
        L.private_directory(fd)
        return L.strict_json(L.read_pinned(fd, path.name, expected))
    finally:
        os.close(fd)

def prepare(replica, source_raw, source_sig, public, key_pin, root, ordinary_mounts,
            ordinary_witness, native_readback, vault_mount, vault_fence_sha256,
            validator, issued_ms, expires_ms, *, now_ms=None):
    """Inputs come from external independent pins, never generated from target state.

    The typed readback and witness must agree exactly. The CLI verifies each
    externally supplied byte pin; callers of this pure helper must do so first.
    """
    now = int(time.time() * 1000) if now_ms is None else now_ms
    exported = L.verify_replica(replica, source_raw, source_sig, public, key_pin, now_ms=now)
    L.exact(ordinary_mounts, ORDINARY)
    L.exact(ordinary_witness, ("enrollment_generation", *ORDINARY))
    L.exact(native_readback, ("mounts", "ordinary", "tables", "serving_authorized", "vault_session_opened"))
    L.exact(native_readback["mounts"], ORDINARY)
    L.exact(native_readback["tables"], ORDINARY)
    L.require(native_readback["mounts"] == ordinary_mounts
              and native_readback["ordinary"] == ordinary_witness
              and native_readback["serving_authorized"] is False
              and native_readback["vault_session_opened"] is False)
    tables = stage.source_tables(replica, source_raw)
    L.require(native_readback["tables"] == {lane: tables[lane] for lane in ORDINARY})
    # Vault is a separate, independently pinned critical descriptor and
    # nonsecret fence custody. Ordinary witness/route readback cannot supply it.
    L.exact(vault_mount, ("connection", "pin"))
    mounts = dict(ordinary_mounts, vault=vault_mount)
    # Only deterministic application metadata hashes are computed here. None
    # of the route/descriptor pins or native table generations are synthesized.
    _, current = stage.proposal(replica, source_raw, exported, root, mounts)
    plan = {
        "format": "zh-terminal-native-stage-v1",
        "source_manifest_sha256": exported["manifest_sha256"],
        "destination_root": str(root),
        "issued_ms": issued_ms,
        "expires_ms": expires_ms,
        "mounts": mounts,
        "current": current,
        "ordinary": ordinary_witness,
        "tables": tables,
        "vault_fence_sha256": vault_fence_sha256,
        "validator": validator,
    }
    # Reuse the actual final-stage validation, but only as unsigned preflight.
    stage.verify_plan(plan, exported, replica, root, source_raw, now)
    stage.check_descriptors(mounts)
    L.require(L.digest(L.read_external(validator["path"], 64 << 20)) == validator["sha256"])
    origin = Path(L.strict_json(source_raw)["origin_root"])
    L.require(stage.separated(root, (replica, origin)) and not os.path.lexists(root))
    fd = L.directory(root.parent)
    try:
        L.private_directory(fd)
    finally:
        os.close(fd)
    L.require(L.verify_replica(replica, source_raw, source_sig, public, key_pin, now_ms=now) == exported)
    stage.check_descriptors(mounts)
    return stage.encode(plan)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replica", "manifest", "signature", "destination", "ordinary-mounts",
                 "ordinary-mounts-sha256", "ordinary-witness", "ordinary-witness-sha256",
                 "native-readback", "native-readback-sha256", "vault-mount", "vault-mount-sha256",
                 "vault-fence-sha256", "validator", "validator-sha256", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--issued-ms", required=True, type=int)
    parser.add_argument("--expires-ms", required=True, type=int)
    args = parser.parse_args()
    try:
        start = int(time.time() * 1000)
        replica = Path(args.replica)
        root = Path(args.destination)
        output = Path(args.output)
        raw = L.read_external(args.manifest, L.MAX_FILE)
        sig = L.read_external(args.signature, 64)
        origin = Path(L.strict_json(raw)["origin_root"])
        L.require(stage.separated(output, (replica, origin, root)))
        inputs = [
            (Path(args.ordinary_mounts), args.ordinary_mounts_sha256),
            (Path(args.ordinary_witness), args.ordinary_witness_sha256),
            (Path(args.native_readback), args.native_readback_sha256),
            (Path(args.vault_mount), args.vault_mount_sha256),
        ]
        L.require(len({p for p, _ in inputs}) == len(inputs)
                  and all(stage.separated(p, (replica, origin, root)) and p != output and L.pin(pin) for p, pin in inputs))
        documents = [pinned_doc(p, pin) for p, pin in inputs]
        prepared = prepare(replica, raw, sig, L.read_external(L.PUBLIC, 512), L.RAW_KEY,
                           root, *documents, args.vault_fence_sha256,
                           {"path": args.validator, "sha256": args.validator_sha256},
                           args.issued_ms, args.expires_ms, now_ms=start)
        L.require(documents == [pinned_doc(p, pin) for p, pin in inputs]
                  and int(time.time() * 1000) < args.expires_ms)
        L.write_private_bytes(str(output), prepared, replica, str(origin))
        print(json.dumps({"status": "unsigned-proposal", "plan_sha256": L.digest(prepared),
                          "serving_authorized": False, "owner_approval_required": True}, sort_keys=True))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError, UnicodeError):
        raise SystemExit("native stage proposal refused") from None

if __name__ == "__main__":
    main()
