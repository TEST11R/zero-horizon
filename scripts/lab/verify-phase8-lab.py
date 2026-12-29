#!/usr/bin/python3 -I
"""ERA 76c52a1 lab only. AI work, NOT RELEASE, not independently reviewed by a human specialist.

Run from trusted source with python3 -I. Supply a private, activation-owner
controlled parent. Only the returned directory is input to subsequent package,
rollback and owner checks. Never execute build logs/scripts or reopen the source.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

KEY = "6f05561c2961f104ad7b3bd728aa5b5f080da2e580f907b816bb41f86311a289"
RAW_KEY = "0f9442f3f967dd995eaf787556c345c46a605da3ed67ec325f4eefa08e126700"
MANIFEST = "2537439a1231a4829841f2f3427ee68925f32969b950a8d5fc243db63d3e8a67"
SIGNATURE = "7189984a14d9c1a22ef552bf00153704610d90fe0e2ecfab705f51b288e8e52c"
SIG = "SHA256SUMS.lab-ed25519.sig"
EXEC = set("""arcum-zh-host mini-horizon-app-install mini-horizon-host
mini-horizon-local-pair mini-horizon-mcp mini-horizon-runtime-amf
zero-horizon-panel zero-horizon-terminal-v4 zero-horizon-tls-proxy zh-module-worker""".split())
FILES = EXEC | set("STATUS build.log build.sh clients.log clients.sh modes.log".split())
# A distinct explicit profile for the canonical recovery build. A legacy
# manifest cannot be reinterpreted as this profile or vice versa.
NATIVE_EXEC = EXEC | {"ssdb", "zh-t4-worker", "zh-segmented-import", "verify-phase8-lab.py"}
NATIVE_FILES = NATIVE_EXEC | {"build-receipt.json", "build.log"}
NATIVE_ARTIFACTS = set("""arcum-zh-host zh-t4-worker ssdb mini-horizon-app-install
mini-horizon-host mini-horizon-local-pair mini-horizon-mcp
mini-horizon-runtime-amf zh-module-worker zh-segmented-import""".split())
NATIVE_LAUNCHERS = NATIVE_EXEC - NATIVE_ARTIFACTS
NATIVE_HISTORY_CLIENT = "a1bad442dc705457b856f17a1f7124bac0dcef78"
WITNESSED_GRID_REVISION = "feb8a6a4d1d66f9e7a914f0d2aee5bcb59f51335"
WITNESSED_GRID_TREE = "5801423e0f4ef8d4becdcfd3173b09f97869be6d"
WITNESSED_GRID_BINARY = "1af1713da044ccef498f5c75e125e372b074da7ec03528920ac5574a72f743c5"
WITNESSED_MIGRATION_LOG = "15ef4d314d1ca1196e406d274614431352587fafdb6e5339b94b6072effe3def"
STARTUP_GRID_REVISION = "ab1925a85b49875a483ed7ce6bad7902a4dd3336"
STARTUP_GRID_TREE = "83416fef4ab36bbeab89fb8189ef4e14915a83ca"
STARTUP_GRID_BINARY = "bcd44602ba17585b8d8965798c130304b325c24643c60215cbe56c8a7260df85"
STARTUP_MIGRATION_LOG = "d4c6a94f58abb833f15c6331565ccd6614d6b1001706249cb59f7d20ba9c1629"
STARTUP_REGRESSION_LOG = "72cf3d558d286c10686a8a6dbf67f934aa20544f6768f72d1e864f44415b2a70"
STARTUP_PEER_LOG = "5007eacb1a6c782b23263a766f153949829859d514d7604ec7eb0c9554b76568"
STARTUP_ENGINE_EVIDENCE = "3697ba16fdb258f81a7f6a1cf9947da04085d617a04d433c67d4e1c51b220edd"

PUBLIC = "/var/lib/zeromium-lab/checkpoints/grok/owner-key-LAB/owner-ed25519.pub"
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def require(ok):
    if not ok:
        raise ValueError("lab verification refused")


def directory(path):
    parts = Path(path).parts
    require(parts and parts[0] == "/" and ".." not in parts)
    fd = os.open("/", DIR)
    try:
        for component in parts[1:]:
            child = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read(fd, name, limit):
    require(name not in ("", ".", "..") and "/" not in name)
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "rb") as f:
        info = os.fstat(handle)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        data = f.read(limit + 1)
        require(len(data) == info.st_size)
        return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_pin(pin):
    return isinstance(pin, str) and len(pin) == 64 and all(c in "0123456789abcdef" for c in pin)


def valid_git_pin(pin):
    return isinstance(pin, str) and len(pin) == 40 and all(c in "0123456789abcdef" for c in pin)


def verify_native_receipt(receipt, observed, profile="native-grid"):
    """Verify build-only custody; neither this nor a lab signature grants activation."""
    require(profile in ("native-grid", "native-witnessed-grid", "native-witnessed-startup-grid"))
    startup = profile == "native-witnessed-startup-grid"
    witnessed = profile != "native-grid"
    mode = "platform-owned-native-witnessed-startup-grid" if startup else "platform-owned-native-witnessed-grid" if witnessed else "platform-owned-native-grid"
    revision = STARTUP_GRID_REVISION if startup else WITNESSED_GRID_REVISION if witnessed else "2e42809b6bc81d92618fc3add7f74e2e6f01724f"
    tree = STARTUP_GRID_TREE if startup else WITNESSED_GRID_TREE if witnessed else "5a81d9b94b60434992d8c502dadcd757aef6ae2f"
    require(isinstance(receipt, dict) and receipt.get("mode") == mode
            and valid_git_pin(receipt.get("commit")) and valid_git_pin(receipt.get("tree"))
            and receipt.get("canonical_grid_revision") == revision
            and receipt.get("terminal_grid_client_revision") == NATIVE_HISTORY_CLIENT
            and receipt.get("release_signed") is False
            and receipt.get("activation_authorized") is False
            and receipt.get("anp_production_ready") is False)
    require(set(observed) >= NATIVE_EXEC)
    artifacts = receipt.get("artifacts")
    require(isinstance(artifacts, dict) and set(artifacts) == NATIVE_ARTIFACTS)
    for name, record in artifacts.items():
        require(isinstance(record, dict) and record.get("sha256") == observed[name])
    launchers = receipt.get("launcher_sha256")
    require(isinstance(launchers, dict) and set(launchers) == NATIVE_LAUNCHERS)
    require(all(launchers[name] == observed[name] for name in NATIVE_LAUNCHERS))
    require(all(artifacts[name].get("features") == ["external-auth", "native-durable"]
                for name in ("mini-horizon-runtime-amf", "zh-segmented-import")))
    require(all(artifacts[name].get("features") == ["native-grid"]
                and artifacts[name].get("grid_client_revision") == NATIVE_HISTORY_CLIENT
                for name in ("arcum-zh-host", "zh-t4-worker")))
    require(artifacts["ssdb"].get("source_revision") == receipt["canonical_grid_revision"]
            and artifacts["ssdb"].get("source_tree") == tree
            and valid_pin(artifacts["ssdb"].get("build_evidence_sha256")))
    if witnessed:
        require(observed["ssdb"] == (STARTUP_GRID_BINARY if startup else WITNESSED_GRID_BINARY)
                and artifacts["ssdb"].get("witnessed_migration_native_qualified") is True
                and artifacts["ssdb"].get("migration_test_log_sha256") == (STARTUP_MIGRATION_LOG if startup else WITNESSED_MIGRATION_LOG))
    if startup:
        require(artifacts["ssdb"].get("build_evidence_sha256") == STARTUP_ENGINE_EVIDENCE
                and artifacts["ssdb"].get("startup_regressions_passed") == 3
                and artifacts["ssdb"].get("startup_test_log_sha256") == STARTUP_REGRESSION_LOG
                and artifacts["ssdb"].get("peer_failure_test_log_sha256") == STARTUP_PEER_LOG
                and artifacts["ssdb"].get("migration_test_payload_bytes") == 65555
                and artifacts["ssdb"].get("full_size_verified") is False)



def verify(src, dst, public, *, manifest_pin=MANIFEST, signature_pin=SIGNATURE, profile="legacy"):
    require(valid_pin(manifest_pin) and valid_pin(signature_pin))
    require(profile in ("legacy", "native-grid","native-witnessed-grid","native-witnessed-startup-grid"))
    files = NATIVE_FILES if profile in ("native-grid","native-witnessed-grid","native-witnessed-startup-grid") else FILES
    executable = NATIVE_EXEC if profile in ("native-grid","native-witnessed-grid","native-witnessed-startup-grid") else EXEC
    names = set(os.listdir(src))
    required = files | {SIG, "SHA256SUMS"}
    # Unsigned annotations are never copied or interpreted.
    require(required <= names <= required | {SIG + ".b64", "SIGNATURE-NOTE.txt"})
    keydir = directory(Path(public).parent)
    try:
        key = read(keydir, Path(public).name, 512)
    finally:
        os.close(keydir)
    require(digest(key) == KEY)
    sig = read(src, SIG, 64)
    manifest = read(src, "SHA256SUMS", 4096)
    require(len(sig) == 64 and digest(sig) == signature_pin and digest(manifest) == manifest_pin)
    for name, data in (("owner.pub", key), (SIG, sig), ("SHA256SUMS", manifest)):
        (dst / name).write_bytes(data)
    der = subprocess.check_output(
        ["/usr/bin/openssl", "pkey", "-pubin", "-in", "owner.pub", "-outform", "DER"],
        cwd=dst, env={}, timeout=5, stderr=subprocess.DEVNULL)
    require(len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100"))
    require(digest(der[12:]) == RAW_KEY)
    subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin",
                    "-inkey", "owner.pub", "-rawin", "-in", "SHA256SUMS", "-sigfile", SIG],
                   cwd=dst, env={}, check=True, timeout=5, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    lines = manifest.decode("ascii").splitlines()
    require(len(lines) == len(files))
    observed = {}
    for name, line in zip(sorted(files), lines):
        data = read(src, name, 32 << 20)
        require(line == digest(data) + "  " + name)
        path = dst / name
        path.write_bytes(data)
        require(path.read_bytes() == data)
        path.chmod(0o500 if name in executable else 0o400)
        observed[name] = digest(data)
    if profile in ("native-grid","native-witnessed-grid","native-witnessed-startup-grid"):
        verify_native_receipt(json.loads((dst / "build-receipt.json").read_text()), observed,profile)
    subprocess.run(["/usr/bin/sha256sum", "--check", "--strict", "--status", "SHA256SUMS"],
                   cwd=dst, env={}, check=True, timeout=15, stderr=subprocess.DEVNULL)


def stage(source, parent, public=PUBLIC, *, manifest_pin=MANIFEST, signature_pin=SIGNATURE, profile="legacy"):
    # Both digests are supplied by independent current owner custody, not
    # derived from the candidate directory. The lab public-key pin is fixed.
    require(valid_pin(manifest_pin) and valid_pin(signature_pin))
    out = directory(parent)
    try:
        info = os.fstat(out)
        require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
        # Require a stable, trusted parent chain for later pathname consumers.
        for ancestor in Path(parent).parents:
            st = ancestor.lstat()
            require(st.st_uid in (0, os.geteuid()) and
                    (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX))
        src = directory(source)
        try:
            dst = Path(tempfile.mkdtemp(prefix=".pending-", dir=f"/proc/self/fd/{out}"))
            try:
                verify(src, dst, public, manifest_pin=manifest_pin, signature_pin=signature_pin, profile=profile)
                final = "verified-era-lab-" + dst.name.split("-")[-1]
                os.rename(dst.name, final, src_dir_fd=out, dst_dir_fd=out)
                return Path(parent) / final
            except BaseException:
                shutil.rmtree(dst)
                raise
        finally:
            os.close(src)
    finally:
        os.close(out)



# The requested build and the currently signed build remain separate.
REQUESTED = "496f5450cc87c2e70d9056e110915ec34380540e013dda2f7950d087562a59d1"
CANDIDATE = "/data/zeromium-build/candidates/phase8-cpu-only-91e7818"
BACKUP = "/var/backups/zero-horizon-phase8-pre-20261229-054717"
BACKUP_PIN = "0b403532603e83ae91f3ae8a3fdbe59f9bc81315cef9734124029ec945c7966c"


def private_dir(path):
    fd = directory(path)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        os.close(fd)
        raise ValueError("private directory required")
    return fd


def file_hash(root, name, limit):
    parts = name.split("/")
    require(all(p not in ("", ".", "..") for p in parts))
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        raw = os.open(parts[-1], os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=fd)
        with os.fdopen(raw, "rb") as f:
            st = os.fstat(raw)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= limit)
            h = hashlib.sha256()
            left = st.st_size
            while left:
                chunk = f.read(min(left, 1024 * 1024))
                require(chunk)
                h.update(chunk)
                left -= len(chunk)
            require(not f.read(1) and os.fstat(raw).st_ctime_ns == st.st_ctime_ns)
            return h.hexdigest()
    finally:
        os.close(fd)


def rollback_inventory(path, pin):
    fd = private_dir(path)
    try:
        raw = read(fd, "SHA256SUMS", 16384)
        require(digest(raw) == pin)
        seen = set()
        for line in raw.decode("ascii").splitlines():
            expected, name = line.split("  ", 1)
            require(name not in seen and len(seen) < 64)
            seen.add(name)
            limit = 512 << 20 if name == "zero-horizon.online.tar" else 64 << 20
            require(file_hash(fd, name, limit) == expected)
        require({"zero-horizon.online.tar", "bin/zero-ssdb-running-executable",
                 "bin/zero-horizon-running-executable", "systemd/zero-horizon.service"} <= seen)
        return len(seen)
    finally:
        os.close(fd)


def candidate_check(path):
    fd = directory(path)
    try:
        require(digest(read(fd, "SHA256SUMS", 4096)) == REQUESTED)
        if SIG not in os.listdir(fd):
            return "signature missing"
        if MANIFEST != REQUESTED:
            return "fresh signature pin requires independent verification"
        with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
            verify(fd, Path(tmp), PUBLIC)
        return "signature and files verified, lab only"
    finally:
        os.close(fd)


def current_candidate_check(path, manifest_pin, signature_pin, profile, *, public=PUBLIC):
    """Check the explicitly selected candidate, not a historical build."""
    require(valid_pin(manifest_pin) and valid_pin(signature_pin))
    require(profile in ("legacy", "native-grid", "native-witnessed-grid",
                        "native-witnessed-startup-grid"))
    fd = directory(path)
    try:
        require(digest(read(fd, "SHA256SUMS", 4096)) == manifest_pin)
        if SIG not in os.listdir(fd):
            return "signature missing; not qualified"
        with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
            verify(fd, Path(tmp), public, manifest_pin=manifest_pin,
                   signature_pin=signature_pin, profile=profile)
        return "signature and files verified, lab only"
    finally:
        os.close(fd)


def exact_group(*values):
    """Explicit evidence selections must be complete or absent."""
    return all(values) or not any(values)


def config_check(args):
    require(args.config and args.config_sha256)
    path = Path(args.config)
    fd = private_dir(path.parent)
    try:
        st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600)
        require(file_hash(fd, path.name, 65536) == args.config_sha256)
        return "digest matched, runtime --check-amf still required"
    finally:
        os.close(fd)


def native_check(args):
    import runpy
    require(args.native_dir and args.evidence_sha256 and args.origin_sha256
            and args.application and args.generation and args.source_epoch)
    evidence = runpy.run_path(str(Path(__file__).resolve().with_name("ssdb-evidence.py")))
    original = os.open(".", DIR)
    try:
        fd = private_dir(args.native_dir)
        try:
            os.fchdir(fd)
            evidence["check"](args.evidence_sha256, args.origin_sha256, args.application,
                              args.generation, args.source_epoch)
        finally:
            os.close(fd)
    finally:
        os.fchdir(original)
        os.close(original)
    return "intake matched, independent native recovery unqualified"



# Lab candidate member -> installed basename. Renaming the AMF executable is
# intentional; rebuilding the unsuffixed runtime is not equivalent.
INSTALL_MAP = {name: name for name in EXEC}
INSTALL_MAP["mini-horizon-runtime-amf"] = "mini-horizon-runtime"
# These are outside this update manifest but are needed by the serving chain.
# A separately authorized retention record must pin each exact artifact.
RETAINED = {"zh-t4-worker", "python3", "bash"}
IMAGE_ROLE = {
    "runtime": "mini-horizon-runtime",
    "module-worker": "zh-module-worker",
    "terminal-worker": "zh-t4-worker",
    "terminal-host": "arcum-zh-host",
    "panel": "python3",
    "tls-proxy": "python3",
    "terminal-launcher": "bash",
}
SCRIPT_ROLE = {"panel": "zero-horizon-panel",
               "tls-proxy": "zero-horizon-tls-proxy",
               "terminal-launcher": "zero-horizon-terminal-v4"}


def artifact_pins(manifest, pin, retained):
    """Compare trusted exact inputs, not authorization or process attestation."""
    require(digest(manifest) == pin)
    lines = manifest.decode("ascii").splitlines()
    require(len(lines) == len(FILES))
    expected = {}
    for name, line in zip(sorted(FILES), lines):
        checksum, sep, member = line.partition("  ")
        require(sep and member == name and len(checksum) == 64
                and all(c in "0123456789abcdef" for c in checksum))
        if name in INSTALL_MAP:
            expected[INSTALL_MAP[name]] = checksum
    require(set(retained) == RETAINED)
    for name, checksum in retained.items():
        require(len(checksum) == 64 and all(c in "0123456789abcdef" for c in checksum))
        expected[name] = checksum
    return expected


def artifact_compare(root, expected, observed):
    """Read-only comparison of files and independently captured role evidence.

    The root is a private rehearsal/attestation snapshot, not live installation.
    Observed image/script digests must come from a trusted launch observer;
    this comparison does not establish that provenance or capture processes.
    """
    fd = private_dir(root)
    try:
        for name, checksum in expected.items():
            require(file_hash(fd, name, 64 << 20) == checksum)
        require(set(observed) == set(IMAGE_ROLE))
        for role, artifact in IMAGE_ROLE.items():
            want = {"image": expected[artifact]}
            if role in SCRIPT_ROLE:
                want["script"] = expected[SCRIPT_ROLE[role]]
            require(observed[role] == want)
    finally:
        os.close(fd)


def artifact_coverage():
    """Report the package coverage gap without trusting installed filenames."""
    fd = directory(CANDIDATE)
    try:
        manifest = read(fd, "SHA256SUMS", 4096)
        require(digest(manifest) == REQUESTED)
        # No independently signed retained-artifact record has been supplied.
        return ("AMF member maps to mini-horizon-runtime; "
                "BLOCKED: retained zh-t4-worker and interpreter pins, "
                "trusted effective-path/process evidence required")
    finally:
        os.close(fd)


WORKER_DIR = "/data/zeromium-build/candidates/phase8-worker-supplement-91e7818"
WORKER_MANIFEST = "71367ba36c253a8e373ea36156ebbb13e02f1bdd8cdafa8a3779e5675043f572"


def worker_coverage(candidate=CANDIDATE, supplement=WORKER_DIR):
    """Read-only pairing, never a trust source or a replacement for verify()."""
    import json
    src = directory(candidate)
    try:
        parent = read(src, "SHA256SUMS", 4096)
        require(digest(parent) == REQUESTED)
        wrapper = digest(read(src, "zh-module-worker", 32 << 20))
        require((wrapper + "  zh-module-worker").encode() in parent.splitlines())
    finally:
        os.close(src)
    fd = directory(supplement)
    try:
        require(set(os.listdir(fd)) <= {"ROLE.json", "zh-t4-worker", "SHA256SUMS", SIG})
        manifest = read(fd, "SHA256SUMS", 512)
        require(digest(manifest) == WORKER_MANIFEST)
        role = read(fd, "ROLE.json", 4096)
        worker = digest(read(fd, "zh-t4-worker", 32 << 20))
        require(manifest == f"{digest(role)}  ROLE.json\n{worker}  zh-t4-worker\n".encode())
        meta = json.loads(role)
        require(meta["base_manifest_sha256"] == REQUESTED and meta["sha256"] == worker
                and meta["invoker_sha256"] == wrapper and meta["role"] == "terminal-worker"
                and meta["installed_path"] == "/usr/local/bin/zh-t4-worker"
                and meta["invoked_by"] == "/usr/local/bin/zh-module-worker")
        return ("worker bytes paired with candidate; BLOCKED: independent lab signatures, "
                "interpreter provenance and launch evidence required")
    finally:
        os.close(fd)


def os_coverage():
    import runpy
    check = runpy.run_path(str(Path(__file__).resolve().with_name("phase8_os.py")))
    src = directory(CANDIDATE)
    try:
        check["shebangs"](lambda member: read(src, member, 32 << 20))
    finally:
        os.close(src)
    return check["report"]()


def preflight(argv):
    import argparse
    p = argparse.ArgumentParser(description="ERA lab diagnostics only. No activation.")
    for arg in ("config", "config-sha256", "native-dir", "evidence-sha256",
                "origin-sha256", "application"):
        p.add_argument("--" + arg)
    p.add_argument("--generation", type=int)
    p.add_argument("--source-epoch", type=int)
    for arg in ("candidate", "candidate-manifest-sha256",
                "candidate-signature-sha256", "backup", "backup-manifest-sha256"):
        p.add_argument("--" + arg)
    p.add_argument("--candidate-profile", choices=("legacy", "native-grid",
                   "native-witnessed-grid", "native-witnessed-startup-grid"))
    args = p.parse_args(argv)
    if not exact_group(args.candidate, args.candidate_manifest_sha256,
                       args.candidate_signature_sha256, args.candidate_profile):
        p.error("candidate path, profile and both independent digest pins are required together")
    if not exact_group(args.backup, args.backup_manifest_sha256):
        p.error("backup path and independent manifest digest are required together")
    if args.candidate:
        if not (valid_pin(args.candidate_manifest_sha256)
                and valid_pin(args.candidate_signature_sha256)):
            p.error("invalid candidate digest pin")
        candidate = lambda: current_candidate_check(
            args.candidate, args.candidate_manifest_sha256,
            args.candidate_signature_sha256, args.candidate_profile)
    else:
        candidate = lambda: candidate_check(CANDIDATE)
    if args.backup and not valid_pin(args.backup_manifest_sha256):
        p.error("invalid backup manifest digest pin")
    backup = args.backup or BACKUP
    backup_pin = args.backup_manifest_sha256 or BACKUP_PIN
    checks = [
        ("selected candidate" if args.candidate else "historical candidate", candidate),
        ("historical artifact coverage", artifact_coverage),
        ("historical worker supplement", worker_coverage),
        ("historical retained OS dependencies", os_coverage),
        ("configuration", lambda: config_check(args)),
        ("native SSDB", lambda: native_check(args)),
        ("selected rollback inventory" if args.backup else "historical online rollback files",
         lambda: f"{rollback_inventory(backup, backup_pin)} hashes matched; consistency unqualified"),
    ]
    for label, check in checks:
        try:
            result = check()
        except (ValueError, OSError, subprocess.SubprocessError):
            result = "missing or refused"
        print(label, result, sep=" — ")
    # The existing native intake verifies metadata only. No combination of
    # flags can assert a current restore witness or authorize a service stop.
    sys.exit("BLOCKED: native recovery and consistent rollback not qualified. No changes made.")

if __name__ == "__main__":
    if sys.argv[1:2] == ["--preflight"]:
        preflight(sys.argv[2:])
    try:
        if len(sys.argv) == 4 and sys.argv[1] == "--era-lab-only":
            print(stage(*sys.argv[2:]))
        elif len(sys.argv) == 6 and sys.argv[1] == "--era-lab-pinned":
            print(stage(sys.argv[2], sys.argv[3], manifest_pin=sys.argv[4], signature_pin=sys.argv[5]))
        elif len(sys.argv) == 6 and sys.argv[1] == "--era-native-lab-pinned":
            print(stage(sys.argv[2], sys.argv[3], manifest_pin=sys.argv[4],
                        signature_pin=sys.argv[5], profile="native-grid"))
        elif len(sys.argv) == 6 and sys.argv[1] == "--era-witnessed-native-lab-pinned":
            print(stage(sys.argv[2], sys.argv[3], manifest_pin=sys.argv[4],
                        signature_pin=sys.argv[5], profile="native-witnessed-grid"))
        elif len(sys.argv) == 6 and sys.argv[1] == "--era-witnessed-startup-lab-pinned":
            print(stage(sys.argv[2], sys.argv[3], manifest_pin=sys.argv[4],
                        signature_pin=sys.argv[5], profile="native-witnessed-startup-grid"))
        else:
            sys.exit("usage: --era-lab-only ABSOLUTE_CANDIDATE PRIVATE_PARENT or "
                     "--era-lab-pinned|--era-native-lab-pinned|--era-witnessed-native-lab-pinned|--era-witnessed-startup-lab-pinned ABSOLUTE_CANDIDATE PRIVATE_PARENT MANIFEST_PIN SIGNATURE_PIN")
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("lab verification refused")
