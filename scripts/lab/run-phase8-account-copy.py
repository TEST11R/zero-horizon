#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Execute only an independently signed exact account projection plan on a
separately provisioned private copied destination. Recheck the complete frozen
source and signed plan before/after; never start a listener. A refused or
uncertain destination is quarantined until exact readback, never blindly retry.
"""
import argparse
import importlib.util
import json
import os
import subprocess
import time
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "prepare_account", Path(__file__).with_name("prepare-phase8-account-copy.py"))
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)
L = P.L
C = P.C


def execute(replica, raw, source_sig, plan_raw, plan_sig, public, key_pin,
            witness, binary, binary_sha256, run_root, mode, *, require_era_guard=False):
    now = int(time.time() * 1000)
    before = L.verify_replica(replica, raw, source_sig, public, key_pin, now_ms=now)
    L.verify_signature(plan_raw, plan_sig, public, key_pin)
    plan = L.strict_json(plan_raw)
    L.require(mode in ("apply", "reconcile") and plan["issued_ms"] <= now < plan["expires_ms"]
              and plan["expires_ms"] <= before["expires_ms"])
    # Reconstruct the exact deterministic originally signed proposal after
    # verifying the independently signed source *currently* remains fresh.
    L.require(P.prepare(replica, raw, source_sig, public, key_pin, witness,
                        now_ms=plan["issued_ms"]) == plan_raw)
    origin = Path(plan["source_origin"])
    destination = Path(plan["destination_root"])
    L.require(C.disjoint(run_root, replica, origin, destination, Path("/var/lib/zero-horizon"),
                         Path("/var/lib/zero-ssdb"), Path("/home/ubuntu/zeromium-owner-keys")))
    binary = Path(binary)
    L.require(C.disjoint(binary, replica, origin, destination, run_root, Path("/var/lib/zero-horizon"),
                         Path("/var/lib/zero-ssdb"), Path("/home/ubuntu/zeromium-owner-keys"))
              and L.pin(binary_sha256))
    # Only the independently pinned exact build, copied into an isolated
    # private execution folder. No production launcher or process touched.
    binary_bytes = L.read_external(binary, 64 << 20)
    L.require(L.digest(binary_bytes) == binary_sha256)
    if require_era_guard:
        subprocess.run(["/usr/bin/python3", "-I", str(Path(__file__).with_name("guard-unit-paths.py")),
                        str(destination), str(run_root)], env={}, check=True, timeout=30,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    parent = L.directory(run_root.parent)
    try:
        L.private_directory(parent)
        os.mkdir(run_root.name, 0o700, dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)
    for name, value in (("plan.json", plan_raw), ("plan.sig", plan_sig), ("public.pem", public),
                        ("offline-copy", binary_bytes)):
        L.write_private_bytes(str(run_root / name), value, replica, origin)
    exe = run_root / "offline-copy"
    os.chmod(exe, 0o700)
    der = subprocess.check_output(["/usr/bin/openssl", "pkey", "-pubin", "-in",
                                   str(run_root / "public.pem"), "-outform", "DER"],
                                  env={}, timeout=5, stderr=subprocess.DEVNULL)
    L.require(len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100")
              and L.digest(der[12:]) == key_pin)
    L.write_private_bytes(str(run_root / "public.raw"), der[12:], replica, origin)
    if int(time.time() * 1000) >= plan["expires_ms"]:
        raise ValueError("expired before offline copy")
    if require_era_guard:
        subprocess.run(["/usr/bin/python3", "-I", str(Path(__file__).with_name("guard-unit-paths.py")),
                        str(destination), str(run_root)], env={}, check=True, timeout=30,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    result = subprocess.run([str(exe), "legacy-account-copy", mode, str(run_root / "plan.json"),
                             L.digest(plan_raw), str(run_root / "plan.sig"), str(run_root / "public.raw")],
                            env={}, timeout=120, check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL)
    L.require(0 < len(result.stdout) <= 65536)
    receipt = L.strict_json(result.stdout)
    L.require(receipt["format"] == "zh-t4-account-copy-result-v1"
              and receipt["plan_sha256"] == L.digest(plan_raw)
              and receipt["source_manifest_sha256"] == L.digest(raw)
              and receipt["source_generation"] == before["enrollment_generation"]
              and receipt["source_category_digest"] == bytes(plan["source_category_digest"]).hex()
              and receipt["accounts"] == len(plan["accounts"]) and receipt["ships"] == len(plan["ships"])
              and receipt["members"] == len(plan["members"])
              and receipt["commercial_rows_changed"] is False
              and receipt["serving_authorized"] is False and receipt["activation_authorized"] is False
              and receipt["outcome"] in (("exact",) if mode == "apply" else ("ready", "exact")))
    end = int(time.time() * 1000)
    L.require(end < plan["expires_ms"]
              and L.verify_replica(replica, raw, source_sig, public, key_pin, now_ms=end) == before
              and P.prepare(replica, raw, source_sig, public, key_pin, witness,
                            now_ms=plan["issued_ms"]) == plan_raw
              and L.read_external(exe, 64 << 20) == binary_bytes)
    receipt["original_category_rows_unchanged"] = True
    receipt["original_category_evidence"] = C.category_evidence(before)
    receipt["offline_binary_sha256"] = binary_sha256
    L.write_private_bytes(str(run_root / "receipt.json"), C.encode(receipt), replica, origin)
    # Print only nonsecret aggregate outcome. Full custody evidence remains private.
    return {"outcome": receipt["outcome"], "plan_sha256": receipt["plan_sha256"],
            "accounts": receipt["accounts"], "ships": receipt["ships"], "members": receipt["members"],
            "source_rows_unchanged": True, "activation_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replica", "manifest", "manifest-sha256", "signature", "witness",
                 "witness-sha256", "plan", "plan-sha256", "plan-signature", "binary",
                 "binary-sha256", "run-root"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--mode", choices=("apply", "reconcile"), required=True)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        raw = L.read_external(args.manifest, L.MAX_FILE)
        witness_raw = L.read_external(args.witness, 65536)
        plan_raw = L.read_external(args.plan, 65536)
        L.require(L.pin(args.manifest_sha256) and L.digest(raw) == args.manifest_sha256
                  and L.strict_json(raw)["origin_root"] == str(P.ORIGIN)
                  and L.pin(args.witness_sha256) and L.digest(witness_raw) == args.witness_sha256
                  and L.pin(args.plan_sha256) and L.digest(plan_raw) == args.plan_sha256)
        result = execute(Path(args.replica), raw, L.read_external(args.signature, 64),
                         plan_raw, L.read_external(args.plan_signature, 64),
                         L.read_external(L.PUBLIC, 4096), L.RAW_KEY, L.strict_json(witness_raw),
                         args.binary, args.binary_sha256, Path(args.run_root), args.mode, require_era_guard=True)
        print(json.dumps(result))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, UnicodeError, subprocess.SubprocessError):
        raise SystemExit("offline account copy refused or unresolved; preserve stage, reconcile only") from None


if __name__ == "__main__":
    main()
