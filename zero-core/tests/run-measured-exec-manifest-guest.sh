#!/bin/sh
set -eu
[ "$#" -eq 3 ] || { echo "usage: $0 KERNEL_IMAGE ROOTFS_TEMPLATE_DIR OUTPUT_DIR" >&2; exit 2; }
kernel=$(realpath "$1")
template=$(realpath "$2")
out=$(realpath -m "$3")
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
zero=$(CDPATH= cd -- "$here/.." && pwd)
qemu=qemu-system-aarch64
runs=3
[ -n "$(printenv QEMU_SYSTEM_AARCH64 2>/dev/null || true)" ] && qemu=$(printenv QEMU_SYSTEM_AARCH64)
[ -n "$(printenv E2E_RUNS 2>/dev/null || true)" ] && runs=$(printenv E2E_RUNS)
command -v "$qemu" >/dev/null 2>&1
command -v cpio >/dev/null 2>&1
command -v gzip >/dev/null 2>&1
command -v mkfs.ext4 >/dev/null 2>&1
command -v truncate >/dev/null 2>&1
test -f "$kernel"
make -C "$zero" bin/arcum-measured-exec-manifest-guest \
    bin/arcum-measured-exec-manifest-init bin/exec-verity-target
mkdir -p "$out"
sha256sum "$kernel" "$zero/bin/arcum-measured-exec-manifest-guest" \
    "$zero/bin/arcum-measured-exec-manifest-init" "$zero/bin/exec-verity-target" \
    /usr/lib/aarch64-linux-gnu/libcrypto.so.3 > "$out/input-sha256.txt"

for run in $(seq 1 "$runs"); do
    work="$out/run-$run"
    rm -rf "$work"
    mkdir -p "$work/root/bin" "$work/root/tmp" "$work/root/usr/lib/aarch64-linux-gnu" \
        "$work/root/lib/aarch64-linux-gnu" "$work/ext4-root"
    cp "$zero/bin/arcum-measured-exec-manifest-init" "$work/root/init"
    cp "$zero/bin/arcum-measured-exec-manifest-guest" \
       "$work/root/bin/arcum-measured-exec-manifest-guest"
    cp /usr/lib/aarch64-linux-gnu/libcrypto.so.3 "$work/root/usr/lib/aarch64-linux-gnu/"
    cp -L /lib/aarch64-linux-gnu/libc.so.6 "$work/root/lib/aarch64-linux-gnu/"
    cp -L /lib/ld-linux-aarch64.so.1 "$work/root/lib/"
    chmod 0755 "$work/root/init" "$work/root/bin/arcum-measured-exec-manifest-guest"
    cp "$zero/bin/exec-verity-target" "$work/ext4-root/approved"
    cp "$zero/bin/exec-verity-target" "$work/ext4-root/unregistered"
    cp "$zero/bin/exec-verity-target" "$work/ext4-root/plain"
    # Keep the unregistered fixture executable but give it a distinct
    # fs-verity digest, so a signed digest/path mismatch is real.
    printf 'UNREGISTERED-FIXTURE' >> "$work/ext4-root/unregistered"
    chmod 0755 "$work/ext4-root/"*
    truncate -s 64M "$work/verity.ext4"
    mkfs.ext4 -F -O verity -b 4096 -q -d "$work/ext4-root" "$work/verity.ext4"
    (cd "$work/root" && find . -print0 | sort -z | cpio --null -o -H newc 2>/dev/null | gzip -n -9 > "$work/initramfs.cpio.gz")
    timeout 240 "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 \
        -nographic -monitor none -no-reboot \
        -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
        -drive if=none,id=verity,file="$work/verity.ext4",format=raw \
        -device virtio-blk-device,drive=verity \
        -append 'console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1' \
        > "$work/serial.log" 2>&1 || {
            echo "FAIL signed manifest QEMU run $run" >&2
            tail -180 "$work/serial.log" >&2
            exit 1
        }
    grep -q 'ZH040_SIGNED_MANIFEST_MEASURED_EXEC_PASS' "$work/serial.log" || {
        echo "FAIL signed manifest acceptance marker missing in run $run" >&2
        tail -180 "$work/serial.log" >&2
        exit 1
    }
    if grep -aEq 'Kernel panic|BUG:|WARNING:.*workqueue' "$work/serial.log"; then
        echo "FAIL kernel fault signature in run $run" >&2
        exit 1
    fi
    gzip -n -9 -c "$work/serial.log" > "$work/serial.log.gz"
    sha256sum "$work/verity.ext4" "$work/initramfs.cpio.gz" \
        "$work/serial.log" "$work/serial.log.gz" >> "$out/input-sha256.txt"
    echo "PASS signed manifest measured-exec QEMU run $run"
done
