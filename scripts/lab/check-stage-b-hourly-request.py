#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Read-only hourly Grok origin pickup. No copy, migration, adoption, signing,
account mutation, publication or activation. Never opens the live origin.
A fresh origin remains independent of the signed destination witness bundle.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess

def module(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

R = module("stage_b", "preflight-phase8-stage-b.py")
L = R.L
PARENT = Path("/data/zeromium-build/candidates")
BRANCH = "work/t4-inspection-denial-20270101"
COMMIT = "efcc0faeb26574462f7a75a0d011ae9cad6b83ed"
SOURCE = Path("/data/zeromium-build/t4-inspection-denial-20270101")
TREE = "d0c7ea041d2041f74eaa4c13732903f02e1167ca"
NATIVE = Path("/data/zeromium-build/t4-composed-ssdb-4415529-20270101/evidence/bin/ssdb-legacy-stage")
HOST = Path("/data/zeromium-build/t4-account-migration-20270101/.item2-evidence/bin/arcum-zh-host")
REQUEST = "GROK-SIGN-REQUEST.json"
SIGNATURE = "origin-manifest.json.lab-ed25519.sig"

def require(ok):
    if not ok:
        raise ValueError("hourly pickup refused")

def canonical(path):
    p = Path(path)
    L.path_parts(str(p))
    require(p.resolve(strict=True) == p)
    return p

def request_snapshot(parent, root, pin):
    parent, root = canonical(parent), canonical(root)
    require(root.parent == parent and root.is_dir())
    path = root / REQUEST
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    raw = L.read_external(path, 8192)
    require(L.pin(pin) and L.digest(raw) == pin and L.stamp(path.lstat()) == L.stamp(info))
    request = L.strict_json(raw)
    L.exact(request, ("type", "branch", "commit", "verifier", "prepare", "notes"))
    require(request["type"] == "stageB-origin"
            and request["branch"] == BRANCH and request["commit"] == COMMIT
            and request["verifier"] == "scripts/lab/verify-phase8-legacy-replica.py"
            and request["prepare"] == "scripts/lab/prepare-phase8-legacy-replica.py"
            and type(request["notes"]) is str)
    return L.stamp(info), info.st_mtime_ns // 1000000

def selected_source():
    # Verify exact local source, not any stale remote branch. No fetch or edit.
    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "-C", str(SOURCE), *args],
                                       env={}, timeout=10, stderr=subprocess.DEVNULL).decode().strip()
    require(git("rev-parse", "HEAD") == COMMIT and git("rev-parse", "HEAD^{tree}") == TREE
            and git("symbolic-ref", "--short", "HEAD") == BRANCH
            and not git("status", "--porcelain", "--untracked-files=no"))
    for file in ("scripts/lab/verify-phase8-legacy-replica.py",
                 "scripts/lab/prepare-phase8-legacy-replica.py"):
        require(git("hash-object", file) == git("rev-parse", "HEAD:" + file))

def manifest_times(raw, request_ms, now_ms):
    signed = L.strict_json(raw)
    require(L.uint(signed["issued_ms"]) and L.uint(signed["expires_ms"])
            and request_ms <= signed["issued_ms"] <= now_ms < signed["expires_ms"]
            <= signed["issued_ms"] + 900000)

def origin_readback(root, replica, manifest, signature, manifest_pin, request_ms, public, pub_pin, at, *, expected_origin):
    root, replica = canonical(root), canonical(replica)
    manifest, signature = canonical(manifest), canonical(signature)
    require(root in replica.parents and root in manifest.parents and root in signature.parents
            and manifest.name == "origin-manifest.json"
            and signature.name == SIGNATURE and signature.parent == manifest.parent)
    for p in (replica, manifest, signature):
        require(R.C.disjoint(p, *R.PROTECTED))
    raw, sig = L.read_external(manifest, L.MAX_FILE), L.read_external(signature, 64)
    require(L.pin(manifest_pin) and L.digest(raw) == manifest_pin)
    manifest_times(raw, request_ms, at)
    require(L.strict_json(raw)["origin_root"] == str(expected_origin))
    # Complete strict 20-member/source-signature verification, not a manifest
    # timestamp alone. Caller provides pinned independent public key.
    summary, _ = R.source_preview(replica, raw, sig, public, pub_pin, at=at)
    return summary, raw, sig

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("status", "preview", "preflight"))
    parser.add_argument("--request-root", required=True)
    parser.add_argument("--request-sha256", required=True)
    for name in ("replica", "manifest", "signature", "manifest-sha256",
                 "bundle-root", "bundle", "bundle-sha256", "bundle-signature"):
        parser.add_argument("--" + name)
    a = parser.parse_args()
    try:
        os.umask(0o077)
        root = Path(a.request_root)
        stamp, request_ms = request_snapshot(PARENT, root, a.request_sha256)
        selected_source()
        origin_args = (a.replica, a.manifest, a.signature, a.manifest_sha256)
        bundle_args = (a.bundle_root, a.bundle, a.bundle_sha256, a.bundle_signature)
        # Never parse arbitrary signer notes as commands or infer authority.
        refused = os.path.lexists(root / "GROK-SIGN-REFUSED.txt")
        if a.mode == "status":
            require(not any(origin_args + bundle_args))
            signed_material = os.path.lexists(root / "manifest" / SIGNATURE)
            print(json.dumps({"state": "refused" if refused else
                              "signature_material_present_unverified" if signed_material else
                              "signature_note_present" if os.path.lexists(root / "GROK-SIGNATURE-NOTE.txt")
                              else "awaiting_independent_origin",
                              "signature_verified": False, "migration_executed": False,
                              "activation_authorized": False}, sort_keys=True))
            return
        require(not refused and all(origin_args))
        public = L.read_external(L.PUBLIC, 4096)
        start = R.now_ms()
        summary, raw, sig = origin_readback(root, *map(Path, origin_args[:3]),
                                           a.manifest_sha256, request_ms, public, L.RAW_KEY, start, expected_origin=R.ORIGIN)
        if a.mode == "preview":
            require(not any(bundle_args))
            report = summary
        else:
            require(all(bundle_args))
            bundle = L.read_external(a.bundle, L.MAX_FILE)
            require(L.pin(a.bundle_sha256) and L.digest(bundle) == a.bundle_sha256)
            report = R.full_preflight(Path(a.replica), raw, sig, public, L.RAW_KEY,
                                      Path(a.bundle_root), bundle,
                                      L.read_external(a.bundle_signature, 64), NATIVE, HOST)
        now = R.now_ms()
        require(request_snapshot(PARENT, root, a.request_sha256) == (stamp, request_ms)
                and now < report["expires_ms"])
        manifest_times(raw, request_ms, now)
        require(L.read_external(a.manifest, L.MAX_FILE) == raw
                and L.read_external(a.signature, 64) == sig)
        # Even a successful preflight is not permission to adopt or serve.
        print(json.dumps(report, sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, UnicodeError,
            OverflowError, subprocess.SubprocessError):
        raise SystemExit("hourly Stage B pickup refused; no mutation or activation authorized") from None

if __name__ == "__main__":
    main()
