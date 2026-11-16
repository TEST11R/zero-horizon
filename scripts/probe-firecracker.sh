#!/bin/sh
# Record whether an already-fetched Firecracker binary runs, and whether
# jailer can build a chroot here. Does not boot a guest (no kernel shipped).
set -eu
FC="${1:-}"
JAIL="${2:-}"
if [ -z "$FC" ] || [ ! -x "$FC" ]; then
    echo "NOT_RUN firecracker binary not provided"
    exit 0
fi
echo "VERSION $($FC --version | head -n 1)"
if [ -n "$JAIL" ] && [ -x "$JAIL" ]; then
    echo "JAILER $($JAIL --version | head -n 1)"
    set +e
    OUT=$(mktemp)
    mkdir -p /tmp/arcum-jailer-probe
    "$JAIL" --id arcumprobe --exec-file "$FC" --uid 65534 --gid 65534 \
        --chroot-base-dir /tmp/arcum-jailer-probe -- --api-sock /tmp/arcum-fc.sock >"$OUT" 2>&1
    EC=$?
    set -e
    echo "JAILER_EXIT $EC"
    sed 's/^/JAILER_LOG /' "$OUT"
    rm -f "$OUT"
else
    echo "JAILER_NOT_RUN"
fi
echo "KERNEL_BOOT NOT_RUN no guest kernel in tree"
