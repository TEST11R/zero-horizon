#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Prepare file custody only from an externally confirmed quiescent signed
legacy replica, independently complete rollback scope, and nonempty native
SSDB intake evidence. Never read the installed/live origin or stop a service.
No restore qualification, consistency witness, or activation authority.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import time

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("legacy_verifier", HERE / "verify-phase8-legacy-replica.py")
L = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(L)
R = runpy.run_path(str(HERE / "verify-phase8-lab.py"))
N = runpy.run_path(str(HERE / "ssdb-evidence.py"))

# Minimum existing rollback roles, not a replacement for the operator's
# separately pinned exact membership and complete required-role scope.
MIN_ROLES = {
    "zero-horizon.online.tar": "application-state",
    "bin/zero-ssdb-running-executable": "native-engine-executable",
    "bin/zero-horizon-running-executable": "runtime-executable",
    "systemd/zero-horizon.service": "runtime-service-definition",
}
MAX_MEMBERS = 64
CHUNK = 1 << 20

def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def relpath(value):
    L.require(type(value) is str and 0 < len(value) <= 240
              and not value.startswith("/") and not value.endswith("/")
              and all(p not in ("", ".", "..") for p in value.split("/"))
              and all(c.isascii() and (c.isalnum() or c in "/._-") for c in value))
    return value

def role(value):
    L.require(type(value) is str and 0 < len(value) <= 80
              and all(c.isascii() and (c.islower() or c.isdigit() or c == "-") for c in value))
    return value

def disjoint(path, roots):
    L.path_parts(str(path))
    return all(path != other and path not in other.parents and other not in path.parents for other in roots)

def manifest(raw):
    L.require(len(raw) <= 16384 and raw.endswith(b"\n"))
    members = {}
    for line in raw.decode("ascii").splitlines():
        h, name = line.split("  ", 1)
        L.require(L.pin(h) and relpath(name) and name not in members
                  and name != "SHA256SUMS" and len(members) < MAX_MEMBERS)
        members[name] = h
    L.require(set(MIN_ROLES) <= set(members))
    return members

def scope_check(raw, pin, source_raw):
    L.require(L.pin(pin) and L.digest(raw) == pin)
    obj = L.strict_json(raw)
    L.exact(obj, ("format", "source_manifest_sha256", "rollback_manifest_sha256",
                  "members", "required_roles", "native"))
    L.require(obj["format"] == "zh-phase8-rollback-capture-scope-v1"
              and obj["source_manifest_sha256"] == L.digest(source_raw)
              and L.pin(obj["rollback_manifest_sha256"]))
    roles = obj["required_roles"]
    members = obj["members"]
    L.require(type(roles) is list and 0 < len(roles) <= MAX_MEMBERS
              and all(role(r) for r in roles) and len(set(roles)) == len(roles)
              and set(MIN_ROLES.values()) <= set(roles)
              and type(members) is dict and 0 < len(members) <= MAX_MEMBERS
              and all(relpath(p) and role(r) for p, r in members.items())
              and set(members.values()) == set(roles)
              and all(members.get(path) == r for path, r in MIN_ROLES.items()))
    native = obj["native"]
    L.exact(native, ("evidence_sha256", "origin_sha256", "application", "generation", "source_epoch"))
    L.require(L.pin(native["evidence_sha256"]) and L.pin(native["origin_sha256"])
              and type(native["application"]) is str and 0 < len(native["application"]) <= 24
              and all(c.isascii() and c.islower() for c in native["application"])
              and L.uint(native["generation"]) and L.uint(native["source_epoch"]))
    return obj

def child_dir(fd, component):
    child = os.open(component, L.DIR, dir_fd=fd)
    s = os.fstat(child)
    if not (stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and s.st_mode & 0o022 == 0):
        os.close(child)
        raise ValueError("unsafe custody directory")
    return child

def private_root(path):
    fd = L.directory(path)
    try:
        L.private_directory(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise

def scope_members(root, expected):
    """Reject surplus files, symlinks, extra dirs or missing paths."""
    prefixes = set()
    for name in expected:
        parts = relpath(name).split("/")
        prefixes.update("/".join(parts[:i]) for i in range(1, len(parts)))
    actual = set()
    def walk(fd, prefix):
        for name in sorted(os.listdir(fd)):
            path = prefix + name
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                L.require(path in prefixes)
                child = child_dir(fd, name)
                try:
                    walk(child, path + "/")
                finally:
                    os.close(child)
            else:
                L.require(stat.S_ISREG(info.st_mode) and path in expected)
                actual.add(path)
    walk(root, "")
    L.require(actual == set(expected))

def stamp(s):
    return L.stamp(s) + (s.st_gid,)

def member_fd(root, name):
    parts = relpath(name).split("/")
    fd = os.dup(root)
    try:
        for component in parts[:-1]:
            child = child_dir(fd, component)
            os.close(fd)
            fd = child
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise

def stream_member(root, name, expected, limit, prior=None, dest=None):
    """Stable identity and verified bytes; optional exclusive private copy."""
    L.require(L.pin(expected) and 0 < limit <= 512 << 20)
    fd, base = member_fd(root, name)
    try:
        raw = os.open(base, L.FILE, dir_fd=fd)
        with os.fdopen(raw, "rb") as f:
            before = os.fstat(raw)
            first = stamp(before)
            L.require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                      and before.st_nlink == 1 and before.st_mode & 0o022 == 0
                      and 0 < before.st_size <= limit and (prior is None or prior == first))
            h = hashlib.sha256()
            left = before.st_size
            while left:
                chunk = f.read(min(CHUNK, left))
                L.require(chunk)
                h.update(chunk)
                if dest is not None:
                    dest.write(chunk)
                left -= len(chunk)
            L.require(not f.read(1) and stamp(os.fstat(raw)) == first
                      and stamp(os.stat(base, dir_fd=fd, follow_symlinks=False)) == first
                      and h.hexdigest() == expected)
            return first
    finally:
        os.close(fd)

def small_external(path, limit, expected=None):
    L.path_parts(str(path))
    fd = L.directory(path.parent)
    try:
        raw = os.open(path.name, L.FILE, dir_fd=fd)
        with os.fdopen(raw, "rb") as f:
            before = os.fstat(raw)
            first = stamp(before)
            L.require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                      and before.st_nlink == 1 and before.st_mode & 0o022 == 0
                      and 0 < before.st_size <= limit)
            data = f.read(limit + 1)
            L.require(len(data) == before.st_size and stamp(os.fstat(raw)) == first
                      and stamp(os.stat(path.name, dir_fd=fd, follow_symlinks=False)) == first
                      and (expected is None or L.digest(data) == expected))
            return data, first
    finally:
        os.close(fd)

def native_check(path, expected):
    # Reuse exact existing native intake contract. This verifies only
    # opaque bytes + provenance; never claims native snapshot readability.
    before = os.open(".", L.DIR)
    fd = private_root(path)
    try:
        scope_members(fd, {"ssdb", "native.backup", "provenance.json"})
        os.fchdir(fd)
        size = N["check"](expected["evidence_sha256"], expected["origin_sha256"],
                          expected["application"], expected["generation"], expected["source_epoch"])
        L.require(size > 0)
        raw = L.read_pinned(fd, "provenance.json", expected["evidence_sha256"], 4096)
        provenance = L.strict_json(raw)
        L.require(L.pin(provenance["engine_sha256"]) and L.pin(provenance["backup_sha256"])
                  and provenance["size"] == size)
        return {"provenance.json": expected["evidence_sha256"],
                "ssdb": provenance["engine_sha256"], "native.backup": provenance["backup_sha256"]}
    finally:
        os.fchdir(before)
        os.close(before)
        os.close(fd)

def rollback_check(path, expected):
    count = R["rollback_inventory"](path, expected["rollback_manifest_sha256"])
    raw, _ = small_external(path / "SHA256SUMS", 16384, expected["rollback_manifest_sha256"])
    members = manifest(raw)
    L.require(count == len(members) and set(members) == set(expected["members"]))
    return dict(members, SHA256SUMS=expected["rollback_manifest_sha256"])

def limit(category, name):
    if category == "legacy":
        return L.MAX_FILE
    if category == "native":
        return N["MAX_NATIVE"]
    return 512 << 20 if name == "zero-horizon.online.tar" else 64 << 20

def scan(fd, files, category, prior=None):
    scope_members(fd, files)
    result = {name: stream_member(fd, name, h, limit(category, name),
                                  None if prior is None else prior[name])
              for name, h in sorted(files.items())}
    scope_members(fd, files)
    return result

def exclusive_member(root, path):
    parts = relpath(path).split("/")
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
        raw = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                      0o600, dir_fd=fd)
        return fd, raw
    except BaseException:
        os.close(fd)
        raise

def write_new(root, path, raw):
    parent, fd = exclusive_member(root, path)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(fd)
        os.fsync(parent)
    finally:
        os.close(parent)

def copy_member(src, destination, category, name, pin, first):
    parent, fd = exclusive_member(destination, category + "/" + name)
    try:
        with os.fdopen(fd, "wb") as out:
            stream_member(src, name, pin, limit(category, name), first, out)
            out.flush()
            os.fsync(fd)
        os.fsync(parent)
    finally:
        os.close(parent)

def capture(replica, source_manifest, source_signature, scope_path, scope_pin, rollback, native, root,
            public, key_pin, *, now_ms=None):
    now = int(time.time() * 1000) if now_ms is None else now_ms
    evidence = [
        (source_manifest, L.MAX_FILE, None),
        (source_signature, 64, None),
        (scope_path, L.MAX_FILE, scope_pin),
    ]
    originals = [small_external(p, maxlen, pin) for p, maxlen, pin in evidence]
    source_raw, sig, scope_raw = [item[0] for item in originals]
    selected = scope_check(scope_raw, scope_pin, source_raw)
    origin = Path(L.strict_json(source_raw)["origin_root"])
    roots = (replica, rollback, native, root)
    L.require(all(disjoint(p, (origin, *(q for q in roots if q != p))) for p in roots)
              and len(set(roots)) == 4 and not os.path.lexists(root)
              and len({p for p, _, _ in evidence}) == len(evidence)
              and all(disjoint(p, (origin, *roots)) for p, _, _ in evidence))
    exported = L.verify_replica(replica, source_raw, sig, public, key_pin, now_ms=now)
    sources = {"legacy": replica, "rollback": rollback, "native": native}
    expected = {
        "legacy": L.strict_json(source_raw)["files"],
        "rollback": rollback_check(rollback, selected),
        "native": native_check(native, selected["native"]),
    }
    # Missing native evidence, incomplete scope or wrong generation is refused
    # before any destination is created.
    source_fds = {}
    try:
        for category, path in sources.items():
            source_fds[category] = private_root(path)
        first = {k: scan(fd, expected[k], k) for k, fd in source_fds.items()}
        parent = private_root(root.parent)
        try:
            os.mkdir(root.name, 0o700, dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)
        destination = private_root(root)
        try:
            inventory = {}
            for category, fd in source_fds.items():
                for name, pin in sorted(expected[category].items()):
                    copy_member(fd, destination, category, name, pin, first[category][name])
                    inventory[category + "/" + name] = {"sha256": pin, "size": first[category][name][5],
                        "source_mode": stat.S_IMODE(first[category][name][3])}
            for category, path in sources.items():
                # Re-open by pathname and compare root inode to the held
                # directory, then rehash every source member with original stamp.
                reopened = private_root(path)
                try:
                    a, b = os.fstat(source_fds[category]), os.fstat(reopened)
                    L.require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
                    L.require(scan(reopened, expected[category], category, first[category]) == first[category])
                finally:
                    os.close(reopened)
                copied = private_root(root / category)
                try:
                    scan(copied, expected[category], category)
                finally:
                    os.close(copied)
            end = int(time.time() * 1000) if now_ms is None else now_ms
            L.require(L.verify_replica(replica, source_raw, sig, public, key_pin, now_ms=end) == exported
                      and L.verify_replica(root / "legacy", source_raw, sig, public, key_pin, now_ms=end) == exported
                      and rollback_check(root / "rollback", selected) == expected["rollback"]
                      and native_check(root / "native", selected["native"]) == expected["native"])
            L.require(originals == [small_external(p, m, pin) for p, m, pin in evidence])
            approvals = {"source-manifest.json": source_raw, "source-manifest.sig": sig,
                         "rollback-scope.json": scope_raw, "captured-files.json": encode(inventory)}
            for name, raw in approvals.items():
                write_new(destination, name, raw)
            for name, raw in approvals.items():
                stream_member(destination, name, L.digest(raw), L.MAX_FILE)
            receipt = {"format": "zh-phase8-offline-file-capture-v1",
                       "source_manifest_sha256": L.digest(source_raw), "source_signature_sha256": L.digest(sig),
                       "rollback_scope_sha256": scope_pin,
                       "rollback_manifest_sha256": selected["rollback_manifest_sha256"],
                       "native_evidence_sha256": selected["native"]["evidence_sha256"],
                       "source_generation": exported["enrollment_generation"],
                       "native_generation": selected["native"]["generation"],
                       "native_source_epoch": selected["native"]["source_epoch"],
                       "captured_files_sha256": L.digest(encode(inventory)),
                       "member_counts": {k:len(v) for k,v in expected.items()},
                       "file_custody_complete": True, "native_intake_matched": True,
                       "native_restore_qualified": False, "cross_store_consistency_qualified": False,
                       "activation_authorized": False}
            write_new(destination, "offline-capture-receipt.json", encode(receipt))
            return receipt
        finally:
            os.close(destination)
    finally:
        for fd in source_fds.values():
            os.close(fd)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replica", "manifest", "signature", "scope", "scope-sha256",
                 "rollback", "native", "destination"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        result = capture(Path(args.replica), Path(args.manifest), Path(args.signature), Path(args.scope),
                         args.scope_sha256, Path(args.rollback), Path(args.native), Path(args.destination),
                         L.read_external(L.PUBLIC, 512), L.RAW_KEY)
        print(json.dumps(result, sort_keys=True))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError, UnicodeError):
        raise SystemExit("offline capture refused; any partial destination remains quarantined") from None

if __name__ == "__main__":
    main()
