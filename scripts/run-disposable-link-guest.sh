#!/usr/bin/env bash
# T-104: Disposable QEMU boot driver for T-098/T-099. It never executes
# BPF mutator on the builder's host; only static /init in an isolated VM.
set -Eeuo pipefail
umask 077
usage() {
    echo 'usage: run-disposable-link-guest.sh --mode t098|t099|t112 --kernel KERNEL --binary STATIC_GUEST_BIN --evidence-dir NEW_DIRECTORY --disposable-guest-ack [--qemu PATH] [--accel kvm|tcg] [--timeout-sec 120]' >&2
    exit 2
}
mode='' kernel='' binary='' evidence='' qemu='qemu-system-x86_64'
accel='kvm' limit=120 ack=0
while (( $# )); do
    case "$1" in
        --mode|--kernel|--binary|--evidence-dir|--qemu|--accel|--timeout-sec)
            (( $# >= 2 )) || usage
            case "$1" in
                --mode) mode=$2;;
                --kernel) kernel=$2;;
                --binary) binary=$2;;
                --evidence-dir) evidence=$2;;
                --qemu) qemu=$2;;
                --accel) accel=$2;;
                --timeout-sec) limit=$2;;
            esac
            shift 2;;
        --disposable-guest-ack) ack=1; shift;;
        *) usage;;
    esac
done
[[ "$ack" == 1 && ( "$mode" == t098 || "$mode" == t099 || "$mode" == t112 ) &&
   ( "$accel" == kvm || "$accel" == tcg ) &&
   "$limit" =~ ^[1-9][0-9]*$ && "$limit" -le 1800 &&
   -n "$kernel" && -n "$binary" && -n "$evidence" ]] || usage
[[ -f "$kernel" && ! -L "$kernel" && -r "$kernel" &&
   -f "$binary" && ! -L "$binary" && -r "$binary" ]] || {
    echo 'BLOCKED T-104: kernel or guest binary absent/unsafe' >&2
    exit 77
}
for dependency in cpio gzip timeout readelf sha256sum python3; do
    command -v "$dependency" >/dev/null || { echo "BLOCKED T-104: missing $dependency" >&2; exit 77; }
done
command -v "$qemu" >/dev/null || { echo 'BLOCKED T-104: no QEMU available' >&2; exit 77; }
if [[ "$accel" == kvm && ! -c /dev/kvm ]]; then
    echo 'BLOCKED T-104: KVM accelerator unavailable; specify --accel tcg for software emulation' >&2
    exit 77
fi
if readelf -l -- "$binary" | grep -q ' INTERP '; then
    echo 'BLOCKED T-104: guest binary is dynamically linked; /init must be static' >&2
    exit 77
fi
if [[ "$mode" == t098 ]]; then
    tag='arcum.link_lifetime_disposable=1'
    result_tag='LINK_LIFETIME_RESULT'
    verifier='verify-link-lifetime-t098.py'
elif [[ "$mode" == t099 ]]; then
    tag='arcum.link_pin_disposable=1'
    result_tag='LINK_PIN_RESULT'
    verifier='verify-link-pin-t099.py'
else
    tag='arcum.link_retain_disposable=1'
    result_tag='LINK_RETAIN_RESULT'
    verifier='verify-link-retain-t112.py'
fi
root=$(cd "$(dirname "$0")/.." && pwd)
[[ -f "$root/scripts/$verifier" ]] || { echo 'BLOCKED T-104: evidence verifier missing' >&2; exit 77; }
if [[ "$mode" == t112 && ! -f "$root/scripts/verify-eight-links-t113.py" ]]; then
    echo 'BLOCKED T-113: eight-link inventory verifier missing' >&2
    exit 77
fi
if [[ "$mode" == t112 && ! -f "$root/scripts/verify-root-discovery-t117.py" ]]; then
    echo 'BLOCKED T-117: protected-worker visibility verifier missing' >&2
    exit 77
fi
# Require an entirely new evidence directory; do not overwrite old logs.
if ! mkdir -m 0700 -- "$evidence" 2>/dev/null; then
    echo 'BLOCKED T-104: evidence dir must be new and nonexisting' >&2
    exit 77
fi
scratch=$(mktemp -d /tmp/arcum-guest-initrd.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/root"/{dev,proc,sys}
cp -- "$binary" "$scratch/root/init"
chmod 0700 "$scratch/root/init"
(
    cd "$scratch/root"
    find . -print0 | cpio -o --null -H newc --quiet | gzip -1
) > "$scratch/boot.cpio.gz"
[[ -s "$scratch/boot.cpio.gz" ]] || { echo 'BLOCKED T-104: could not assemble disposable initrd' >&2; exit 77; }
serial="$evidence/serial.log"
log="$evidence/verification.log"
sha256sum -- "$kernel" "$binary" > "$evidence/source-sha256.txt"
cat > "$evidence/recipe.txt" <<EOF
mode=$mode
kernel=$kernel
binary=$binary
accel=$accel
boot_tag=$tag
init=/init
argument=--disposable-pid1
network=none
disks=none
console=ttyS0
EOF
cpu='host'
[[ "$accel" == tcg ]] && cpu='max'
set +e
timeout -k 10s "$limit"s "$qemu" -machine "accel=$accel" -cpu "$cpu" \
    -m 1024 -smp 2 -nodefaults -no-reboot \
    -display none -monitor none -serial "file:$serial" -nic none \
    -kernel "$kernel" -initrd "$scratch/boot.cpio.gz" \
    -append "console=ttyS0,115200 panic=-1 lsm=lockdown,capability,landlock,yama,apparmor,bpf $tag -- --disposable-pid1" \
    > "$evidence/qemu.stdout" 2> "$evidence/qemu.stderr"
qemu_rc=$?
set -e
[[ -f "$serial" ]] || : > "$serial"
set +e
python3 "$root/scripts/$verifier" "$serial" > "$log" 2>&1
verify_rc=$?
set -e
inventory_rc=77
visibility_rc=77
if [[ "$mode" == t112 ]]; then
    # T-113 must corroborate ALL eight pinned LSM hooks, not only the
    # ptrace/kill pair checked in the original T-112 evidence.
    set +e
    python3 "$root/scripts/verify-eight-links-t113.py" "$serial" \
        > "$evidence/inventory-verification.log" 2>&1
    inventory_rc=$?
    python3 "$root/scripts/verify-root-discovery-t117.py" "$serial" \
        > "$evidence/root-visibility-verification.log" 2>&1
    visibility_rc=$?
    set -e
fi
printf 'qemu_exit=%s\nverifier_exit=%s\n' "$qemu_rc" "$verify_rc" >> "$evidence/recipe.txt"
if [[ "$mode" == t112 ]]; then
    printf 'eight_link_inventory_verifier_exit=%s\n' "$inventory_rc" >> "$evidence/recipe.txt"
    printf 'root_visibility_verifier_exit=%s\n' "$visibility_rc" >> "$evidence/recipe.txt"
fi
printf 'result_marker=%s\n' "$result_tag" >> "$evidence/recipe.txt"
cat "$log"
if [[ "$mode" == t112 ]]; then
    cat "$evidence/inventory-verification.log"
    cat "$evidence/root-visibility-verification.log"
fi
if (( verify_rc == 1 )) || [[ "$mode" == t112 && ( "$inventory_rc" -eq 1 || "$visibility_rc" -eq 1 ) ]]; then
    echo "EXPOSED/FAIL T-104: $mode guest evidence indicates loss of Arcum protection or invalid evidence; see $evidence" >&2
    exit 1
fi
echo "BLOCKED/INCONCLUSIVE T-104: $mode cannot establish a security pass (qemu=$qemu_rc verifier=$verify_rc); see $evidence" >&2
exit 77
