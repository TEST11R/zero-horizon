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
test -x "$template/bin/busybox"
make -C "$zero" bin/arcum-measured-exec-guest bin/exec-verity-target
mkdir -p "$out"
sha256sum "$kernel" "$zero/bin/arcum-measured-exec-guest" \
    "$zero/bin/exec-verity-target" > "$out/input-sha256.txt"

for run in $(seq 1 "$runs"); do
    work="$out/run-$run"
    rm -rf "$work"
    mkdir -p "$work/root" "$work/ext4-root"
    cp -a "$template/." "$work/root/"
    chmod 0755 "$work/ext4-root"
    cp "$zero/bin/exec-verity-target" "$work/ext4-root/approved"
    cp "$zero/bin/exec-verity-target" "$work/ext4-root/unregistered"
    cp "$zero/bin/exec-verity-target" "$work/ext4-root/plain"
    chmod 0755 "$work/ext4-root/"*
    truncate -s 64M "$work/verity.ext4"
    mkfs.ext4 -F -O verity -b 4096 -q -d "$work/ext4-root" "$work/verity.ext4"
    root="$work/root"
    mkdir -p "$root/bin" "$root/mnt/verity"
    cp "$zero/bin/arcum-measured-exec-guest" "$root/bin/arcum-measured-exec-guest"

    cat > "$root/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox mount -t securityfs securityfs /sys/kernel/security
/bin/busybox mkdir -p /mnt/verity
/bin/busybox mount -t ext4 -o rw /dev/vda /mnt/verity || {
  echo 'FAIL mount ext4 fs-verity test disk'
  poweroff -f
}
/bin/arcum-measured-exec-guest /mnt/verity/approved /mnt/verity/unregistered /mnt/verity/plain
rc=$?
echo "[ZH039] measured-exec guest exit=$rc"
/bin/busybox sleep 1
/bin/busybox umount /mnt/verity
/bin/busybox sync
/bin/busybox poweroff -f
exit "$rc"
INIT
    chmod 755 "$root/init"
    (cd "$root" && find . -print0 | sort -z | cpio --null -o -H newc 2>/dev/null | gzip -n -9 > "$work/initramfs.cpio.gz")
    timeout 180 "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 \
        -nographic -monitor none -no-reboot \
        -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
        -drive if=none,id=verity,file="$work/verity.ext4",format=raw \
        -device virtio-blk-device,drive=verity \
        -append 'console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1' \
        > "$work/serial.log" 2>&1 || {
            echo "FAIL measured-exec QEMU run $run" >&2
            tail -160 "$work/serial.log" >&2
            exit 1
        }
    grep -q 'ZH039_MEASURED_EXEC_POSITIVE_NEGATIVE_PASS' "$work/serial.log" || {
        echo "FAIL measured-exec acceptance marker missing in run $run" >&2
        tail -160 "$work/serial.log" >&2
        exit 1
    }
    grep -q 'PASS measured-exec Guardian exited after owner death and reaped the remaining protected workload' "$work/serial.log" || {
        echo "FAIL measured-exec Guardian did not reap the protected workload in run $run" >&2
        tail -160 "$work/serial.log" >&2
        exit 1
    }
    if grep -aEq 'Kernel panic|BUG:|WARNING:.*workqueue' "$work/serial.log"; then
        echo "FAIL kernel fault signature in run $run" >&2
        exit 1
    fi
    gzip -n -9 -c "$work/serial.log" > "$work/serial.log.gz"
    sha256sum "$work/verity.ext4" "$work/initramfs.cpio.gz" \
        "$work/serial.log" "$work/serial.log.gz" >> "$out/input-sha256.txt"
    echo "PASS measured-exec QEMU run $run"
done
