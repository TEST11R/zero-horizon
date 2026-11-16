#!/bin/sh
# Fail-closed Firecracker launch. Jailer is mandatory. No kernel, no start.
set -eu

FC="${ARCUM_FIRECRACKER:-$(command -v firecracker || true)}"
JAIL="${ARCUM_JAILER:-$(command -v jailer || true)}"
KERNEL="${ARCUM_KERNEL:-}"
ROOTFS="${ARCUM_ROOTFS:-}"

if [ -z "$FC" ] || [ ! -x "$FC" ]; then
    echo "arcum: fail closed: firecracker binary missing" >&2
    exit 2
fi
if [ -z "$JAIL" ] || [ ! -x "$JAIL" ]; then
    echo "arcum: fail closed: jailer binary missing" >&2
    exit 2
fi
if [ ! -c /dev/kvm ]; then
    echo "arcum: fail closed: /dev/kvm missing" >&2
    exit 2
fi
if [ -z "$KERNEL" ] || [ ! -f "$KERNEL" ]; then
    echo "arcum: fail closed: ARCUM_KERNEL is required (measured guest kernel)" >&2
    exit 2
fi
if [ -z "$ROOTFS" ] || [ ! -f "$ROOTFS" ]; then
    echo "arcum: fail closed: ARCUM_ROOTFS is required (ciphertext or measured rootfs)" >&2
    exit 2
fi

ID="${ARCUM_FC_ID:-arcum-guest}"
CHROOT="${ARCUM_JAILER_CHROOT:-/srv/jailer}"
exec "$JAIL" --id "$ID" --exec-file "$FC" --uid 65534 --gid 65534 \
    --chroot-base-dir "$CHROOT" -- --api-sock /run/fc.sock
