#!/usr/bin/env python3
"""Select already installed exact Rust/Cargo for optional native Arcum Auth.
No toolchain install, global default change, source patch or network operation.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

VERSION = "1.95.0"
DIRECTORY = "AMF_PLATFORM_NATIVE_AUTH_TOOLCHAIN_DIR"


class ToolchainError(Exception):
    pass


def output(command):
    try:
        result = subprocess.run(command, check=True, text=True, capture_output=True, timeout=8)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolchainError(f"installed toolchain probe failed: {command[0]}") from exc
    return result.stdout.strip()


def executable(path):
    path = Path(path)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise ToolchainError("native Auth requires installed absolute cargo and rustc executables")
    return path.resolve(strict=True)


def same_file(first, second):
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def exact_version(name, value):
    # Exact stable release only. Reject an older version, nightly and malformed
    # output rather than silently changing the declared reproducibility pin.
    return re.fullmatch(rf"{name} {re.escape(VERSION)} \([^\n]+\)", value) is not None


def select(env, locate=shutil.which, run=output):
    rustup = locate("rustup")
    explicit = env.get(DIRECTORY)
    if explicit:
        directory = Path(explicit)
        if not directory.is_absolute() or not directory.is_dir():
            raise ToolchainError(f"{DIRECTORY} must name an installed absolute bin directory")
        cargo = executable(directory / "cargo")
        rustc = executable(directory / "rustc")
    else:
        installed = []
        if rustup:
            # list and which inspect installed state. Never invoke rustup run,
            # toolchain install, update, default or an unselected proxy.
            installed = [line.split()[0] for line in run([rustup, "toolchain", "list"]).splitlines() if line.strip()]
        if rustup and any(v == VERSION or v.startswith(VERSION + "-") for v in installed):
            cargo = executable(run([rustup, "which", "--toolchain", VERSION, "cargo"]))
            rustc = executable(run([rustup, "which", "--toolchain", VERSION, "rustc"]))
        else:
            cargo_path, rustc_path = locate("cargo"), locate("rustc")
            if not cargo_path or not rustc_path:
                raise ToolchainError("no installed complete native Auth toolchain found")
            cargo, rustc = executable(cargo_path), executable(rustc_path)
    # Do not run a rustup proxy, which could try to download a missing toolchain.
    if any(p.name == "rustup" or rustup and same_file(p, rustup) for p in (cargo, rustc)):
        raise ToolchainError("native Auth requires real installed binaries, not rustup proxies")
    if cargo.parent != rustc.parent or cargo.name != "cargo" or rustc.name != "rustc":
        raise ToolchainError("native Auth cargo and rustc must come from the same installed bin directory")
    if env.get("RUSTC") and not same_file(shutil.which(env["RUSTC"]) or env["RUSTC"], rustc):
        raise ToolchainError("RUSTC override conflicts with exact native Auth compiler")
    if not exact_version("cargo", run([str(cargo), "--version"])) or not exact_version(
        "rustc", run([str(rustc), "--version"])
    ):
        raise ToolchainError("native Auth requires exact stable Rust/Cargo 1.95.0")
    result = str(cargo.parent)
    if "\n" in result or "\r" in result:
        raise ToolchainError("unsafe toolchain directory")
    return result


def main():
    try:
        print(select(os.environ))
    except (ToolchainError, OSError) as exc:
        print(
            f"native Auth preflight: {exc}. The pinned Arcum Auth source requires stable "
            f"Rust {VERSION}; point {DIRECTORY} at an already installed exact toolchain. "
            "No toolchain was installed. Ordinary/external-auth builds keep their existing pins.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
