#!/usr/bin/python3 -I
"""Build an unsigned native-grid lab package from a completed stage.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

No signing, service management, activation, or private key access.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import stat

v = runpy.run_path(str(Path(__file__).resolve().with_name("verify-phase8-lab.py")))
require = v["require"]
directory = v["directory"]
read = v["read"]
digest = v["digest"]


def prepare(stage, log, status, output, commit, tree, receipt_pin, log_pin, *, profile="native-grid"):
    require(profile in ("native-grid","native-witnessed-grid","native-witnessed-startup-grid","native-witnessed-legacy-grid","native-witnessed-critical-fence-grid"))
    critical = profile == "native-witnessed-critical-fence-grid"
    legacy = critical or profile == "native-witnessed-legacy-grid"
    executables = v["CRITICAL_EXEC"] if critical else v["LEGACY_EXEC"] if legacy else v["NATIVE_EXEC"]
    files = v["CRITICAL_FILES"] if critical else v["LEGACY_FILES"] if legacy else v["NATIVE_FILES"]
    require(v["valid_git_pin"](commit) and v["valid_git_pin"](tree))
    require(v["valid_pin"](receipt_pin) and v["valid_pin"](log_pin))
    stage, log, status, output = map(Path, (stage, log, status, output))
    require(all(p.is_absolute() and ".." not in p.parts for p in (stage, log, status, output)))
    require(output.parent.resolve(strict=True) == output.parent)
    require(not output.exists() and not output.is_symlink())
    require(output.parent != stage and not output.is_relative_to(stage))
    parent = v["private_parent"](output.parent)
    stagefd = None
    binfd = None
    result = None
    created = False
    output_info = None
    owned_output = Path(f"/proc/self/fd/{parent}") / output.name
    try:
        stagefd = directory(stage)
        parent_info = os.fstat(parent)
        require(parent_info.st_uid == os.geteuid() and stat.S_IMODE(parent_info.st_mode) == 0o700)
        require(set(os.listdir(stagefd)) == {"bin", "build-receipt.json"})
        binfd = os.open("bin", v["DIR"], dir_fd=stagefd)
        require(set(os.listdir(binfd)) == executables)
        receipt_bytes = read(stagefd, "build-receipt.json", 65536)
        require(digest(receipt_bytes) == receipt_pin)
        receipt = json.loads(receipt_bytes)
        require(isinstance(receipt, dict))
        require(receipt.get("commit") == commit and receipt.get("tree") == tree)
        for evidence, expected_hash in ((status, None), (log, log_pin)):
            fd = directory(evidence.parent)
            try:
                body = read(fd, evidence.name, 4 << 20)
            finally:
                os.close(fd)
            if expected_hash is None:
                require(body == b"STAGE_EXIT=0\n")
            else:
                require(digest(body) == expected_hash)
                build_log = body
        # The private destination is dedicated and exclusive. Nothing is
        # executable until the independently signed profile is verified.
        os.mkdir(output.name, mode=0o700, dir_fd=parent)
        created = True
        result = os.open(output.name, v["DIR"], dir_fd=parent)
        output_info = os.fstat(result)
        require(output_info.st_uid == os.geteuid()
                and stat.S_IMODE(output_info.st_mode) == 0o700
                and not os.listdir(result))
        mode = 0o400 if profile == "native-grid" else 0o600
        observed = {}
        for name in sorted(executables):
            data = read(binfd, name, 32 << 20)
            v["private_write"](result, name, data, mode)
            observed[name] = digest(data)
        v["verify_native_receipt"](receipt, observed, profile, require_provenance=True)
        for name, data in (("build-receipt.json", receipt_bytes), ("build.log", build_log)):
            v["private_write"](result, name, data, mode)
            observed[name] = digest(data)
        require(set(observed) == files)
        manifest = "".join(observed[name] + "  " + name + "\n" for name in sorted(observed)).encode("ascii")
        v["private_write"](result, "SHA256SUMS", manifest, mode)
        expected = files | {"SHA256SUMS"}
        v["private_members"](result, expected, dict.fromkeys(expected, mode))
        require(read(result, "SHA256SUMS", 4096) == manifest)
        for name, expected_hash in observed.items():
            require(digest(read(result, name, 32 << 20)) == expected_hash)
        require(set(os.listdir(stagefd)) == {"bin", "build-receipt.json"}
                and set(os.listdir(binfd)) == executables)
        v["same_directory"](stage, stagefd)
        v["same_directory"](stage / "bin", binfd)
        v["same_directory"](output.parent, parent)
        v["same_directory"](output, result)
        os.fsync(result)
        os.fsync(parent)
        return digest(manifest)
    except BaseException:
        if (created and output_info is not None and owned_output.exists()
                and v["identity"](owned_output.lstat()) == v["identity"](output_info)):
            shutil.rmtree(owned_output)
        raise
    finally:
        if result is not None:
            os.close(result)
        if binfd is not None:
            os.close(binfd)
        if stagefd is not None:
            os.close(stagefd)
        os.close(parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True)
    parser.add_argument("--build-log", required=True)
    parser.add_argument("--stage-status", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--receipt-sha256", required=True)
    parser.add_argument("--log-sha256", required=True)
    parser.add_argument("--profile", choices=("native-grid","native-witnessed-grid","native-witnessed-startup-grid","native-witnessed-legacy-grid","native-witnessed-critical-fence-grid"),default="native-grid")
    args = parser.parse_args()
    os.umask(0o077)
    pin = prepare(args.stage, args.build_log, args.stage_status, args.output,
                  args.commit, args.tree, args.receipt_sha256, args.log_sha256,profile=args.profile)
    print("UNSIGNED_BUILD_ONLY", pin)


if __name__ == "__main__":
    main()

