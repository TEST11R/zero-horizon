#!/usr/bin/env python3
"""Generate a new application from the Mini Horizon V2 Client App Template."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "templates" / "client-app"
SLUG_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
PUBLISHER_RE = re.compile(r"^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$")
APP_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:[.-][a-z0-9]+(?:-[a-z0-9]+)*)+$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
PLACEHOLDER_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")


def fail(message: str) -> None:
    raise SystemExit(f"create-client-app: {message}")


def current_revision() -> str:
    def git(*arguments: str) -> str:
        return subprocess.run(
            ["git", "-C", str(ROOT), *arguments],
            text=True, capture_output=True, check=True,
        ).stdout.strip()

    hint = "pass --sdk-path for local work or --v2-rev with a published Mini Horizon V2 SHA"
    try:
        top = Path(git("rev-parse", "--show-toplevel")).resolve()
        if top != ROOT:
            fail(f"cannot use the enclosing repository as Mini Horizon V2; {hint}")
        origin = git("remote", "get-url", "origin").removesuffix(".git")
        if origin.lower() not in {
            "https://github.com/test11r/mini-horizon-v2",
            "git@github.com:test11r/mini-horizon-v2",
            "ssh://git@github.com/test11r/mini-horizon-v2",
        }:
            fail(f"the checkout is not the standalone Mini Horizon V2 origin; {hint}")
        revision = git("rev-parse", "HEAD")
    except (OSError, subprocess.CalledProcessError):
        fail(f"cannot identify the standalone Mini Horizon V2 revision; {hint}")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        fail("the V2 HEAD is not a full 40-character commit SHA")
    return revision


def validate_sdk_path(sdk: Path) -> None:
    try:
        with (sdk / "Cargo.toml").open("rb") as manifest:
            package = tomllib.load(manifest).get("package", {})
    except (OSError, ValueError):
        fail("--sdk-path must contain a readable Mini Horizon V2 Cargo manifest")
    if not isinstance(package, dict) or package.get("name") != "mini-horizon-v2":
        fail("--sdk-path must point to the mini-horizon-v2 Rust package")


def safe_destination(raw: Path) -> Path:
    destination = raw.expanduser().resolve()
    if destination == ROOT or ROOT in destination.parents:
        fail("output must be a new app directory outside the V2 repository template")
    if destination.exists():
        if not destination.is_dir() or any(destination.iterdir()):
            fail(f"refusing to overwrite non-empty or non-directory destination: {destination}")
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True, help="human-readable application name")
    parser.add_argument("--slug", required=True, help="lowercase kebab-case application slug")
    parser.add_argument("--publisher", required=True, help="publisher ID, e.g. example.publisher")
    parser.add_argument("--app-id", help="preserve an existing stable app ID; defaults to app.<slug>")
    parser.add_argument("--version", default="0.1.0", help="initial app version (default: 0.1.0)")
    parser.add_argument("--output", required=True, type=Path, help="new application directory")
    parser.add_argument("--v2-rev", help="exact Mini Horizon V2 commit SHA to pin")
    parser.add_argument(
        "--sdk-path",
        type=Path,
        help="use a local V2 checkout instead of a pinned Git dependency (development only)",
    )
    parser.add_argument("--runtime", choices=("rust", "python"), default="rust", help="client runtime template")
    args = parser.parse_args()

    name = args.name.strip()
    if not name or len(name) > 80 or any(ord(ch) < 32 for ch in name):
        fail("--name must be 1..80 printable characters")
    if not SLUG_RE.fullmatch(args.slug):
        fail("--slug must be lowercase kebab-case and begin with a letter")
    if not PUBLISHER_RE.fullmatch(args.publisher):
        fail("--publisher must be a lowercase dotted/hyphenated publisher ID")
    if not VERSION_RE.fullmatch(args.version):
        fail("--version must be a stable x.y.z version")
    destination = safe_destination(args.output)
    crate_name = args.slug.replace("-", "_")
    app_id = args.app_id or f"app.{args.slug}"
    if not APP_ID_RE.fullmatch(app_id):
        fail("--app-id must be a stable lowercase dotted/hyphenated ID")

    revision = None
    dependency = ""
    if args.runtime == "python" and (args.sdk_path or args.v2_rev):
        fail("--sdk-path and --v2-rev apply only to the Rust runtime; Python transport is not yet qualified")
    if args.runtime == "rust" and args.sdk_path:
        sdk = args.sdk_path.expanduser().resolve()
        validate_sdk_path(sdk)
        dependency = f'mini-horizon-v2 = {{ path = {json.dumps(str(sdk))} }}'
    elif args.runtime == "rust":
        revision = args.v2_rev or current_revision()
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            fail("--v2-rev must be a full 40-character lowercase commit SHA")
        dependency = (
            'mini-horizon-v2 = { git = "https://github.com/TEST11R/mini-horizon-v2.git", '
            f'rev = "{revision}" }}'
        )

    replacements = {
        "APP_NAME": name,
        "APP_ID": app_id,
        "APP_NAME_RUST": json.dumps(name),
        "APP_ID_JSON": json.dumps(app_id),
        "APP_NAME_JSON": json.dumps(name),
        "PUBLISHER_ID": args.publisher,
        "PUBLISHER_ID_JSON": json.dumps(args.publisher),
        "APP_VERSION": args.version,
        "APP_VERSION_JSON": json.dumps(args.version),
        "CRATE_NAME": crate_name,
        "PACKAGE_NAME": crate_name,
        "RUNTIME": args.runtime,
        "V2_DEPENDENCY": dependency,
    }

    # Render all assets before touching the destination. Replace tokens in
    # the template, not token-like text supplied as application metadata.
    generated: list[tuple[Path, str]] = []

    def replace_token(match: re.Match[str]) -> str:
        token = match.group()
        key = token[2:-2]
        if key not in replacements:
            fail(f"unresolved template token in {relative}: {token}")
        return replacements[key]
    sources = [
        path
        for path in TEMPLATE.rglob("*.template")
        if not path.is_relative_to(TEMPLATE / "rust")
        and not path.is_relative_to(TEMPLATE / "python")
    ]
    sources.extend((TEMPLATE / args.runtime).rglob("*.template"))
    for source in sorted(sources):
        if source.is_relative_to(TEMPLATE / args.runtime):
            relative = source.relative_to(TEMPLATE / args.runtime)
        else:
            relative = source.relative_to(TEMPLATE)
        target_relative_text = str(relative)[:-len(".template")]
        target_relative_text = target_relative_text.replace("{{PACKAGE_NAME}}", crate_name)
        target_relative = Path(target_relative_text)
        target = destination / target_relative
        content = PLACEHOLDER_RE.sub(replace_token, source.read_text(encoding="utf-8"))
        generated.append((target, content))

    destination.mkdir(parents=True, exist_ok=True)
    for target, content in generated:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    print(f"Generated {len(generated)} files for {name} ({app_id})")
    print(f"Output: {destination}")
    if args.runtime == "rust":
        if args.sdk_path:
            print("Dependency: local V2 checkout (development only)")
        else:
            print(f"Dependency: Mini Horizon V2 pinned to {revision}")
    else:
        print("Dependency: standard-library Python starter; no qualified Python V2 transport is bundled")
    print("No app registration, provider installation, permission grant or deployment was performed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
