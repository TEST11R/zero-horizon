#!/usr/bin/env bash
# ZH-T078 lab-only network smoke for the separate x86_64 21C kernel candidate.
# This deliberately boots a disposable test initramfs with -kernel/-initrd.
# It does NOT test the measured UEFI/D4 boot chain or Zeromium policy.
set -Eeuo pipefail

KERNEL=${1:?usage: $0 KERNEL_BZIMAGE SOURCE_21C_DISK_IMAGE [OUTPUT_DIR]}
IMAGE=${2:?usage: $0 KERNEL_BZIMAGE SOURCE_21C_DISK_IMAGE [OUTPUT_DIR]}
OUT=${3:-/tmp/zh078-network-smoke}
for cmd in losetup mount umount cpio gzip qemu-system-x86_64 timeout sha256sum; do
  command -v "$cmd" >/dev/null || { echo "missing command: $cmd" >&2; exit 2; }
done
[[ -f "$KERNEL" && -f "$IMAGE" ]] || { echo "kernel/image input missing" >&2; exit 2; }
mkdir -p "$OUT"
WORK=$(mktemp -d /tmp/zh078-net-smoke.XXXXXX)
LOOP=""
MNT="$WORK/esp"
ROOT="$WORK/root"
mkdir -p "$MNT" "$ROOT"
cleanup() {
  umount "$MNT" 2>/dev/null || true
  [[ -z "$LOOP" ]] || losetup -d "$LOOP" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

LOOP=$(losetup --find --show --read-only --partscan "$IMAGE")
mount -o ro "${LOOP}p1" "$MNT"
gzip -dc "$MNT/boot/initramfs-zeromium-21c.cpio.gz" |
  (cd "$ROOT" && cpio -id --quiet bin/busybox)
umount "$MNT"
losetup -d "$LOOP"
LOOP=""

mkdir -p "$ROOT/etc" "$ROOT/dev" "$ROOT/proc" "$ROOT/sys" "$ROOT/run"
chmod 0755 "$ROOT" "$ROOT/bin"
chmod 0755 "$ROOT/bin/busybox"
# The kernel must resolve the init script interpreter before its first line runs.
ln -s busybox "$ROOT/bin/sh"
cat > "$ROOT/etc/udhcpc.script" <<'UDHCPC'
#!/bin/sh
set -eu
case "${1:-}" in
  deconfig)
    /bin/busybox ifconfig "$interface" 0.0.0.0
    ;;
  bound|renew)
    /bin/busybox ifconfig "$interface" "$ip" netmask "${subnet:-255.255.255.0}" up
    /bin/busybox route del default 2>/dev/null || true
    for gateway in ${router:-}; do
      /bin/busybox route add default gw "$gateway" dev "$interface"
      break
    done
    : > /etc/resolv.conf
    for server in ${dns:-}; do
      echo "nameserver $server" >> /etc/resolv.conf
    done
    ;;
esac
exit 0
UDHCPC
chmod 0755 "$ROOT/etc/udhcpc.script"

cat > "$ROOT/init" <<'INIT'
#!/bin/sh
set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
/bin/busybox --install -s /bin
/bin/busybox mkdir -p /proc /sys /dev /run
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs dev /dev
echo "ZH078_NET_INIT=START"
i=0
while [ "$i" -lt 15 ] && [ ! -e /sys/class/net/eth0 ]; do
  /bin/busybox sleep 1
  i=$((i + 1))
done
[ -e /sys/class/net/eth0 ] || { echo "ZH078_NET_DEVICE=FAIL"; /bin/busybox poweroff -f; }
echo "ZH078_NET_DEVICE=PASS"
udhcpc -i eth0 -q -n -t 8 -T 2 -s /etc/udhcpc.script
ifconfig eth0
route -n
echo "ZH078_DHCP=PASS"
ping -c 1 -W 5 10.0.2.2
echo "ZH078_GATEWAY_PING=PASS"
if nslookup example.com 10.0.2.3; then
  echo "ZH078_DNS=PASS"
else
  echo "ZH078_DNS=UNAVAILABLE"
fi
echo "ZH078_NETWORK_SMOKE=PASS"
sync
/bin/busybox poweroff -f
while :; do /bin/busybox sleep 3600; done
INIT
chmod 0755 "$ROOT/init"

(
  cd "$ROOT"
  find . -print0 | cpio --null -o --format=newc --owner=0:0 --quiet
) | gzip -n > "$OUT/network-smoke-initramfs.cpio.gz"

sha256sum "$KERNEL" "$IMAGE" "$OUT/network-smoke-initramfs.cpio.gz" > "$OUT/input-sha256.txt"
set +e
timeout 120 qemu-system-x86_64 \
  -machine q35,accel=tcg -cpu max -m 512 \
  -kernel "$KERNEL" -initrd "$OUT/network-smoke-initramfs.cpio.gz" \
  -append "console=ttyS0,115200n8 rdinit=/init panic=-1 lsm=capability" \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
  -nographic -no-reboot -monitor none -serial stdio \
  > "$OUT/serial.log" 2>&1
QEMU_RC=$?
set -e
printf 'ZH078_QEMU_EXIT=%s\n' "$QEMU_RC" >> "$OUT/serial.log"
cat "$OUT/serial.log"
# QEMU returns 1 for this TCG power-down path on some builds; accept it only
# when the guest reached the explicit ACPI power-off marker.
if [[ "$QEMU_RC" -ne 0 ]] && ! grep -Fq 'reboot: Power down' "$OUT/serial.log"; then
  echo "QEMU exit=$QEMU_RC without guest power-down marker" >&2
  exit 1
fi
grep -Fq 'ZH078_NET_DEVICE=PASS' "$OUT/serial.log"
grep -Fq 'ZH078_DHCP=PASS' "$OUT/serial.log"
grep -Fq 'ZH078_GATEWAY_PING=PASS' "$OUT/serial.log"
grep -Fq 'ZH078_NETWORK_SMOKE=PASS' "$OUT/serial.log"
echo "ZH078_NETWORK_SMOKE_EVIDENCE=$OUT"
