#!/usr/bin/env bash
# Boot Arcum Zero + Zeromium 21C x86_64 Lab OS Image in QEMU/OVMF UEFI
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d /tmp/zero-os-boot.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

cp "$DIR/zeromium-21c-zero-os-x86_64.img"     "$WORK/vda.img"
cp "$DIR/zeromium-runner-vdb.img"             "$WORK/vdb.img"
cp "$DIR/zeromium-protected-root-vdc.img"     "$WORK/vdc.img"
cp "$DIR/zeromium-protected-zc-vdd.img"       "$WORK/vdd.img"
cp /usr/share/OVMF/OVMF_VARS_4M.fd            "$WORK/OVMF_VARS.fd"

exec qemu-system-x86_64 \
  -machine q35 -cpu max -m 1024 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file="$WORK/OVMF_VARS.fd" \
  -drive file="$WORK/vda.img",format=raw,if=virtio \
  -drive file="$WORK/vdb.img",format=raw,if=virtio,readonly=on \
  -drive file="$WORK/vdc.img",format=raw,if=virtio \
  -drive file="$WORK/vdd.img",format=raw,if=virtio \
  -nographic -no-reboot -monitor none -serial stdio
