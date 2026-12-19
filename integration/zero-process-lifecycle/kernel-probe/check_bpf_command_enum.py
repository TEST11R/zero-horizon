#!/usr/bin/env python3
"""Verify the disposable BPF command test table covers the local UAPI enum."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--header", default="/usr/include/linux/bpf.h")
    parser.add_argument("--source", default="task_storage_spawn_probe.c")
    args = parser.parse_args()

    header_path = Path(args.header)
    source_path = Path(args.source)
    try:
        header = header_path.read_text(encoding="utf-8")
        source = source_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: cannot read input: {exc}", file=sys.stderr)
        return 2

    enum_match = re.search(r"\benum\s+bpf_cmd\s*\{(.*?)\};", header, re.DOTALL)
    if not enum_match:
        print(f"ERROR: enum bpf_cmd not found in {header_path}", file=sys.stderr)
        return 2

    body = re.sub(r"/\*.*?\*/", "", enum_match.group(1), flags=re.DOTALL)
    body = re.sub(r"//.*", "", body)
    values: dict[str, int] = {}
    canonical_by_value: dict[int, str] = {}
    current = -1

    for raw_item in body.split(","):
        item = raw_item.strip()
        if not item:
            continue
        match = re.fullmatch(r"([A-Za-z_]\w*)\s*(?:=\s*(.+))?", item, re.DOTALL)
        if not match:
            print(f"ERROR: unsupported enum expression: {item!r}", file=sys.stderr)
            return 2
        name, expression = match.groups()
        if not name.startswith("BPF_"):
            continue
        if expression is None:
            current += 1
        else:
            expression = expression.strip()
            if expression in values:
                current = values[expression]
            else:
                try:
                    current = int(expression, 0)
                except ValueError:
                    print(f"ERROR: cannot evaluate {name} = {expression}", file=sys.stderr)
                    return 2
        values[name] = current
        canonical_by_value.setdefault(current, name)

    table_match = re.search(
        r"zh_bpf_command_cases\s*\[\s*\]\s*=\s*\{(.*?)\};",
        source,
        re.DOTALL,
    )
    if not table_match:
        print("ERROR: zh_bpf_command_cases table not found", file=sys.stderr)
        return 2
    listed = re.findall(r"\{\s*(BPF_[A-Z0-9_]+)\s*,", table_match.group(1))
    expected = set(canonical_by_value.values())
    actual = set(listed)
    duplicates = sorted(name for name in actual if listed.count(name) > 1)
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)

    if missing or extra or duplicates or len(listed) != len(expected):
        if missing:
            print("MISSING:", ", ".join(missing), file=sys.stderr)
        if extra:
            print("EXTRA:", ", ".join(extra), file=sys.stderr)
        if duplicates:
            print("DUPLICATE:", ", ".join(duplicates), file=sys.stderr)
        print(
            f"ERROR: enum has {len(expected)} distinct command values; table has {len(listed)} entries",
            file=sys.stderr,
        )
        return 1

    print(
        f"PASS: {len(expected)} distinct enum bpf_cmd values are represented exactly once "
        f"in {source_path} (header: {header_path})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
