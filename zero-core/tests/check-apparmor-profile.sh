#!/usr/bin/env bash
# Syntax-only AppArmor profile test. Never loads profiles into a live kernel.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
profile="$root/enforcement/apparmor/arcum-broker"
if ! command -v apparmor_parser >/dev/null 2>&1; then
    echo "BLOCKED apparmor_parser unavailable; syntax not checked"
    exit 77
fi
if apparmor_parser -Q -K "$profile"; then
    echo "PASS AppArmor profile compiles offline (not an enforcement test)"
    exit 0
fi
echo "FAIL AppArmor profile did not compile" >&2
exit 1
