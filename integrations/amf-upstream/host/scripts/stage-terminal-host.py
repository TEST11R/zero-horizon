#!/usr/bin/env python3
"""Unprivileged staging, not installer activation or a release signature.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()



def stage_platform_owned(source, target, stage, commit, tree):
    """Build the existing platform-owned runtime and its application client.

    No installation, configuration, credentials, signatures or listener.
    """
    variants = [
        ("integrations/amf-upstream/Cargo.toml", "zero-horizon-amf-upstream",
         "external-auth,r2d2-provider", ("mini-horizon-runtime-amf",)),
        ("apps/arcum-terminal-v4/Cargo.toml", "arcum-zh-host", "",
         ("arcum-zh-host",)),
        ("components/mini-horizon/Cargo.toml", "mini-horizon-v2", "",
         ("mini-horizon-local-pair", "zh-module-worker", "mini-horizon-host",
          "mini-horizon-app-install", "mini-horizon-mcp")),
    ]
    built = {}
    for relative, package, features, names in variants:
        manifest = source / relative
        lockfile = manifest.with_name("Cargo.lock")
        assert manifest.is_file() and lockfile.is_file()
        cmd = ["cargo", "build", "--locked", "--offline", "--release",
               "--manifest-path", str(manifest), "--target-dir", str(target),
               "--package", package, "--message-format=json"]
        for name in names:
            cmd += ["--bin", name]
        if features:
            cmd += ["--features", features]
        result = subprocess.run(cmd, cwd=source, capture_output=True, text=True, timeout=240)
        if result.returncode:
            raise RuntimeError("selected platform build failed: " + result.stderr[-2000:])
        found = {}
        for line in result.stdout.splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            name = event.get("target", {}).get("name")
            if event.get("reason") != "compiler-artifact" or not event.get("executable") or name not in names:
                continue
            assert name not in found and package in event["package_id"]
            artifact = Path(event["executable"]).resolve(strict=True)
            assert artifact.is_relative_to(target) and artifact.name == name
            found[name] = artifact, {
                "package_id": event["package_id"], "manifest": relative,
                "manifest_sha256": sha(manifest), "lock_sha256": sha(lockfile),
                "features": features.split(",") if features else [],
                "sha256": sha(artifact),
            }
        assert set(found) == set(names), "missing or ambiguous platform executable"
        assert not set(built).intersection(found)
        built.update(found)
    assert git(source, "rev-parse", "HEAD") == commit
    assert git(source, "rev-parse", "HEAD^{tree}") == tree
    assert not git(source, "status", "--porcelain")
    # All builds finish before any output prefix is created.
    stage.mkdir(mode=0o700)
    bin_dir = stage / "bin"
    bin_dir.mkdir(mode=0o700)
    for name, (artifact, record) in built.items():
        dest = bin_dir / name
        shutil.copyfile(artifact, dest)
        dest.chmod(0o755)
        assert sha(dest) == record["sha256"]
    scripts = {}
    for name in ("zero-horizon-terminal-v4", "zero-horizon-tls-proxy",
                 "zero-horizon-panel"):
        body = subprocess.check_output(["git", "-C", str(source), "show", "HEAD:scripts/" + name])
        dest = bin_dir / name
        dest.write_bytes(body)
        dest.chmod(0o755)
        scripts[name] = sha(dest)
    receipt = {
        "label": "AI work, NOT RELEASE, not independently reviewed by a human specialist",
        "mode": "platform-owned-amf", "commit": commit, "tree": tree,
        "artifacts": {name: record for name, (_, record) in built.items()},
        "launcher_sha256": scripts, "release_signed": False,
        "activation_authorized": False, "anp_production_ready": False,
    }
    # A receipt is emitted last; incomplete stages never have a receipt.
    with (stage / "build-receipt.json").open("x") as out:
        json.dump(receipt, out, indent=2, sort_keys=True)
        out.write("\n")
    print(json.dumps(receipt, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("default", "amf", "amf-cpu-lab", "platform-owned-amf"))
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--stage", required=True, type=Path)
    args = parser.parse_args()
    assert os.geteuid() != 0, "do not run build/staging as root"
    source = args.source.resolve(strict=True)
    target = args.target.resolve()
    stage = args.stage.absolute()
    assert not stage.exists() and not stage.is_symlink()
    assert stage.parent.resolve(strict=True) == stage.parent
    assert not git(source, "status", "--porcelain"), "source checkout must be clean"
    commit = git(source, "rev-parse", "HEAD")
    tree = git(source, "rev-parse", "HEAD^{tree}")
    target.mkdir(parents=True, exist_ok=True)
    marker = target / ".zh-terminal-host-mode"
    try:
        with marker.open("x") as out:
            out.write(args.mode + "\n")
    except FileExistsError:
        assert marker.read_text().strip() == args.mode, "refuse cross-variant target reuse"
    if args.mode == "platform-owned-amf":
        stage_platform_owned(source, target, stage, commit, tree)
        return
    relative = ("integrations/amf-upstream/host/Cargo.toml" if args.mode in ("amf", "amf-cpu-lab")
                else "apps/arcum-terminal-v4/Cargo.toml")
    manifest = source / relative
    lockfile = manifest.with_name("Cargo.lock")
    assert manifest.is_file() and lockfile.is_file()
    package = "zero-horizon-amf-terminal-host" if args.mode in ("amf", "amf-cpu-lab") else "arcum-zh-host"
    cmd = ["cargo", "build", "--locked", "--offline", "--release",
           "--manifest-path", str(manifest), "--target-dir", str(target),
           "--package", package, "--bin", "arcum-zh-host", "--message-format=json"]
    if args.mode == "amf-cpu-lab":
        cmd.extend(["--features", "cpu-lab"])
    result = subprocess.run(cmd, cwd=source, capture_output=True, text=True, timeout=240)
    if result.returncode:
        raise RuntimeError("selected host build failed: " + result.stderr[-2000:])
    artifacts = []
    for line in result.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (event.get("reason") == "compiler-artifact" and event.get("executable")
                and event.get("target", {}).get("name") == "arcum-zh-host"):
            artifacts.append(event)
    assert len(artifacts) == 1, "expected one exact executable build event"
    artifact = Path(artifacts[0]["executable"]).resolve(strict=True)
    assert artifact.is_relative_to(target) and artifact.name == "arcum-zh-host"
    assert package in artifacts[0]["package_id"]
    assert git(source, "rev-parse", "HEAD") == commit
    assert not git(source, "status", "--porcelain")
    stage.mkdir(mode=0o700)
    (stage / "bin").mkdir(mode=0o700)
    binary = stage / "bin/arcum-zh-host"
    expected = sha(artifact)
    shutil.copyfile(artifact, binary)
    binary.chmod(0o755)
    assert sha(binary) == expected
    scripts = {}
    for name in ("zero-horizon-terminal-v4", "zero-horizon-tls-proxy"):
        path = "scripts/" + name
        body = subprocess.check_output(["git", "-C", str(source), "show", "HEAD:" + path])
        dst = stage / "bin" / name
        dst.write_bytes(body)
        dst.chmod(0o755)
        scripts[name] = sha(dst)
    receipt = {
        "label": "AI work, NOT RELEASE, not independently reviewed by a human specialist",
        "mode": args.mode, "commit": commit, "tree": tree, "manifest": relative,
        "manifest_sha256": sha(manifest), "lock_sha256": sha(lockfile),
        "package_id": artifacts[0]["package_id"], "binary_sha256": expected,
        "launcher_sha256": scripts,
        "release_signed": False, "activation_authorized": False,
    }
    (stage / "build-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("optimized Python is unsupported for checked staging")
    os.umask(0o077)
    main()
