#!/usr/bin/env python3
"""Inspect independently pinned inactive host candidate bytes; never execute them."""

import argparse
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import sys
from contextlib import ExitStack


HOST = "mini-horizon-host"
CONFIG = "host.conf"
MACHINES = {"x86_64-linux": 62, "aarch64-linux": 183}
FILE_LIMITS = {HOST: 128 * 1024 * 1024, CONFIG: 256}
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def metadata(entry):
    return (
        entry.st_dev, entry.st_ino, entry.st_mode, entry.st_uid,
        entry.st_nlink, entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns,
    )


def open_candidate(path, cleanup):
    # Follow no symbolic links in the path, including intermediary components.
    require(path.is_absolute() and path.anchor == "/" and path.parts[1:]
            and ".." not in path.parts, "expected an absolute candidate directory")
    directory = os.open("/", DIRECTORY_FLAGS)
    try:
        for part in path.parts[1:]:
            next_dir = os.open(part, DIRECTORY_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = next_dir
    except OSError:
        os.close(directory)
        raise
    cleanup.callback(os.close, directory)
    entry = os.fstat(directory)
    require(entry.st_uid == os.geteuid() and stat.S_IMODE(entry.st_mode) == 0o700,
            "expected owner-private candidate directory")
    return directory


def confirm_named_directory(path, opened):
    # A valid open descriptor can remain attached to a directory no longer
    # reachable under the name given by the operator. Re-resolve without
    # symlinks before making a result about that named candidate.
    with ExitStack() as cleanup:
        current = open_candidate(path, cleanup)
        require(os.path.samestat(os.fstat(current), os.fstat(opened)),
                "candidate directory name changed during inspection")


def check_inventory(directory):
    scanner = os.open(".", DIRECTORY_FLAGS, dir_fd=directory)
    try:
        with os.scandir(scanner) as entries:
            names = set()
            for entry in entries:
                require(entry.name in FILE_LIMITS, "unexpected candidate entry")
                names.add(entry.name)
            require(names == FILE_LIMITS.keys(), "incomplete candidate layout")
    finally:
        os.close(scanner)

def check_elf(header, target):
    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01",
            "expected a 64-bit little-endian ELF")
    kind, machine, version = struct.unpack_from("<HHI", header, 16)
    header_size, = struct.unpack_from("<H", header, 52)
    require(kind in (2, 3) and machine == MACHINES[target] and version == 1
            and header_size == 64, "ELF header does not match the target")


def inspect_file(directory, name, mode, digest, cleanup, target, destination, capture):
    initial = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(initial.st_mode), "expected a regular candidate file")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=directory)
    cleanup.callback(os.close, fd)
    before = os.fstat(fd)
    require(metadata(before) == metadata(initial) and before.st_nlink == 1
            and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == mode,
            "expected a private regular single-link candidate file")
    limit = FILE_LIMITS[name]
    require(0 < before.st_size <= limit, "invalid candidate file size")
    output = None
    if destination is not None:
        create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        output = cleanup.enter_context(os.fdopen(
            os.open(name, create, mode, dir_fd=destination), "wb"
        ))
        os.fchmod(output.fileno(), mode)
    sha = hashlib.sha256()
    header = b""
    size = 0
    while data := os.read(fd, min(128 * 1024, limit + 1 - size)):
        size += len(data)
        require(size <= limit, "candidate file too large")
        if name == HOST and len(header) < 64:
            header += data[: 64 - len(header)]
        sha.update(data)
        if capture is not None:
            capture.extend(data)
        if output is not None:
            output.write(data)
    require(size == before.st_size and metadata(os.fstat(fd)) == metadata(before),
            "candidate file changed during inspection")
    actual = sha.hexdigest()
    require(hmac.compare_digest(actual, digest), "candidate digest mismatch")
    if name == HOST:
        check_elf(header, target)
    if output is not None:
        output.flush()
        os.fsync(output.fileno())
        output.close()
    return fd, metadata(before), {"bytes": size, "sha256": actual}


def check_inputs(args):
    require(sys.platform.startswith("linux"), "candidate inspection requires Linux")
    require(re.fullmatch(r"[0-9a-f]{64}", args.host_sha256)
            and re.fullmatch(r"[0-9a-f]{64}", args.config_sha256), "invalid digest pin")


def inspect_layout(directory, args, destination=None, *, config_snapshot=None):
    with ExitStack() as cleanup:
        original = metadata(os.fstat(directory))
        check_inventory(directory)
        artifacts = {}
        for name, mode, digest in (
                (HOST, 0o500, args.host_sha256), (CONFIG, 0o400, args.config_sha256)):
            artifacts[name] = inspect_file(
                directory, name, mode, digest, cleanup, args.target, destination,
                config_snapshot if name == CONFIG else None,
            )
        check_inventory(directory)
        for name, (fd, expected, _) in artifacts.items():
            require(metadata(os.fstat(fd)) == expected
                    and metadata(os.stat(name, dir_fd=directory, follow_symlinks=False)) == expected,
                    "candidate file changed during inspection")
        require(metadata(os.fstat(directory)) == original,
                "candidate directory changed during inspection")
        return {name: artifact[2] for name, artifact in artifacts.items()}


def publish_noreplace():
    try:
        publish = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise Refusal("atomic no-replace publication is unavailable") from None
    publish.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                        ctypes.c_uint]
    publish.restype = ctypes.c_int
    return publish


def same_named_directory(parent, name, directory):
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        return os.path.samestat(os.fstat(directory), named)
    except FileNotFoundError:
        return False


def discard_own_stage(parent, name, staging):
    # No receipt was issued. Preserve uncertain scratch for inspection rather
    # than removing bytes from a directory no longer attached at this name.
    try:
        if not same_named_directory(parent, name, staging):
            return
        for member in FILE_LIMITS:
            try:
                os.unlink(member, dir_fd=staging)
            except FileNotFoundError:
                pass
        if same_named_directory(parent, name, staging):
            os.rmdir(name, dir_fd=parent)
    except OSError:
        # Best effort only: keep the original staging failure authoritative.
        pass


def verify_host_release(args, files):
    # Reconstruct the detached signed inventory from the checked copy.
    # No archive, embedded key, candidate code or service is involved.
    from sdk_bundle import encode, verify_readonly_signature

    require(args.target == os.uname().machine + "-linux", "release target is not local")
    require(re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}",
                         args.release_version), "invalid release version")
    payload = encode({
        "format": "mini-horizon-v2-inactive-host/1",
        "version": args.release_version,
        "target": args.target,
        "files": files,
    })
    require(hashlib.sha256(payload).hexdigest() == args.release_sha256,
            "release inventory pin mismatch")
    try:
        verify_readonly_signature(args, payload)
    except (ValueError, subprocess.SubprocessError, AttributeError):
        raise Refusal("host release signature verification failed") from None


def stage_layout(source, args, cleanup, reference=None):
    require(os.geteuid() != 0, "staging requires an unprivileged candidate owner")
    destination = args.stage_to
    require(destination.is_absolute() and re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", destination.name
    ), "expected an absolute named stage prefix")
    parent = open_candidate(destination.parent, cleanup)
    source_stat, parent_stat = os.fstat(source), os.fstat(parent)
    require(not os.path.samestat(source_stat, parent_stat),
            "stage parent must be separate from the source")
    if reference is not None:
        current, _, _ = reference
        require(not os.path.samestat(os.fstat(current), parent_stat),
                "stage parent must be separate from the current reference")
    publish = publish_noreplace()
    temporary = ".host-stage-" + secrets.token_hex(12)
    os.mkdir(temporary, 0o700, dir_fd=parent)
    staging = None
    published = False
    try:
        staging = os.open(temporary, DIRECTORY_FLAGS, dir_fd=parent)
        os.fchmod(staging, 0o700)
        expected = inspect_layout(source, args, staging)
        require(inspect_layout(staging, args) == expected, "staged inventory mismatch")
        if getattr(args, "stage_release_to", None) is not None:
            verify_host_release(args, expected)
            require(inspect_layout(staging, args) == expected, "signed copy changed")
        os.fsync(staging)
        require(same_named_directory(parent, temporary, staging),
                "stage directory changed during inspection")
        if reference is not None:
            current, pins, prior_check = reference
            require(inspect_layout(current, pins) == prior_check,
                    "current reference changed during staging")
        confirm_named_directory(args.directory, source)
        if reference is not None:
            confirm_named_directory(args.current_reference, reference[0])
        confirm_named_directory(destination.parent, parent)
        # Linux RENAME_NOREPLACE. Never fall back to rename or replace.
        if publish(parent, os.fsencode(temporary), parent, os.fsencode(destination.name), 1):
            raise Refusal("atomic stage publication refused")
        published = True
        try:
            os.fsync(parent)
            confirm_named_directory(destination, staging)
        except (OSError, Refusal):
            raise Refusal("stage publication durability is uncertain; inspect before retrying") from None
        return expected
    finally:
        if staging is not None:
            try:
                if not published:
                    discard_own_stage(parent, temporary, staging)
            finally:
                os.close(staging)


def inspect_current_reference(source, args, cleanup):
    fields = (args.current_reference, args.current_host_sha256, args.current_config_sha256)
    if all(field is None for field in fields):
        return None
    require(all(field is not None for field in fields) and args.stage_to is not None,
            "previous-candidate staging needs all current reference pins and a stage prefix")
    pins = argparse.Namespace(
        target=args.target,
        host_sha256=args.current_host_sha256,
        config_sha256=args.current_config_sha256,
    )
    check_inputs(pins)
    require((pins.host_sha256, pins.config_sha256) != (args.host_sha256, args.config_sha256),
            "previous and current reference must have different pinned bytes")
    current = open_candidate(args.current_reference, cleanup)
    require(not os.path.samestat(os.fstat(source), os.fstat(current)),
            "previous and current reference directories must be distinct")
    return current, pins, inspect_layout(current, pins)


def inspect(args):
    check_inputs(args)
    release = getattr(args, "stage_release_to", None)
    trust = [getattr(args, field, None) for field in
             ("release_version", "release_sha256", "public_key", "signature")]
    if release is not None:
        require(all(trust) and args.stage_to is None and not args.pipe_verified_config
                and args.current_reference is None, "expected separate signed release staging")
        args = argparse.Namespace(**vars(args))
        args.stage_to = release
    else:
        require(all(value is None for value in trust), "release inputs require --stage-release-to")
    with ExitStack() as cleanup:
        source = open_candidate(args.directory, cleanup)
        if args.pipe_verified_config:
            require(args.stage_to is None and all(field is None for field in (
                args.current_reference, args.current_host_sha256, args.current_config_sha256
            )), "config piping is read-only")
            snapshot = bytearray()
            inspect_layout(source, args, config_snapshot=snapshot)
            confirm_named_directory(args.directory, source)
            return bytes(snapshot)
        reference = inspect_current_reference(source, args, cleanup)
        if args.stage_to is None:
            artifacts = inspect_layout(source, args)
            confirm_named_directory(args.directory, source)
            scope = "inactive-host-candidate-bytes-only"
        else:
            artifacts = stage_layout(source, args, cleanup, reference)
            scope = "inactive-host-candidate-copy-only"
        receipt = {
            "scope": scope,
            "elf_target": args.target,
            "files": artifacts,
            "signature_verified": False,
            "service_started": False,
        }
        if release is not None:
            receipt.update({
                "scope": "signed-inactive-host-copy-only",
                "release_version": args.release_version,
                "release_sha256": args.release_sha256,
                "signature_verified": True,
                "active_pointer_changed": False,
            })
        if reference is not None:
            receipt.update({
                "scope": "inactive-host-previous-candidate-copy-only",
                "intent": "stage-explicit-previous-candidate",
                "current_reference_files": reference[2],
                "active_pointer_changed": False,
            })
        return receipt


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--target", required=True, choices=sorted(MACHINES))
    cli.add_argument("--host-sha256", required=True)
    cli.add_argument("--config-sha256", required=True)
    cli.add_argument("--stage-release-to", type=Path, help="new inactive signed prefix only")
    cli.add_argument("--release-version", help="independently expected major.minor.patch")
    cli.add_argument("--release-sha256", help="independent canonical inventory digest")
    cli.add_argument("--public-key", type=Path, help="operator-pinned Ed25519 release PEM")
    cli.add_argument("--signature", type=Path, help="detached raw inventory signature")
    cli.add_argument("--stage-to", type=Path, help="copy to a fresh inactive prefix only")
    cli.add_argument("--current-reference", type=Path,
                     help="separate inactive reference when staging an explicit previous candidate")
    cli.add_argument("--current-host-sha256")
    cli.add_argument("--current-config-sha256")
    cli.add_argument("--pipe-verified-config", action="store_true",
                     help="pipe pinned non-secret config bytes for trusted local validation")
    args = cli.parse_args()
    try:
        if args.pipe_verified_config:
            require(stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode),
                    "verified config output requires a pipe")
            sys.stdout.buffer.write(inspect(args))
            sys.stdout.buffer.flush()
        else:
            print(json.dumps(inspect(args), sort_keys=True, separators=(",", ":")))
    except Refusal as error:
        cli.exit(1, f"candidate refused: {error}\n")
    except OSError:
        cli.exit(1, "candidate refused: cannot securely read the layout\n")


if __name__ == "__main__":
    main()
