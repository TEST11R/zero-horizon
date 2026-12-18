#!/usr/bin/env bash
# T-106: Run T-098 and T-099 in TWO separate disposable QEMU guests.
# Never run the destructive BPF harness on the builder's host.
set -Eeuo pipefail
umask 077
usage() {
    echo 'usage: run-disposable-link-batch.sh --kernel KERNEL --t098-bin STATIC_098 --t099-bin STATIC_099 --evidence-root NEW_DIRECTORY --disposable-guest-ack [--qemu PATH] [--accel kvm|tcg] [--timeout-sec 120]' >&2
    exit 2
}
kernel='' bin98='' bin99='' evidence='' qemu='qemu-system-x86_64'
accel='kvm' limit=120 ack=0
while (( $# )); do
    case "$1" in
        --kernel|--t098-bin|--t099-bin|--evidence-root|--qemu|--accel|--timeout-sec)
            (( $# >= 2 )) || usage
            case "$1" in
                --kernel) kernel=$2;;
                --t098-bin) bin98=$2;;
                --t099-bin) bin99=$2;;
                --evidence-root) evidence=$2;;
                --qemu) qemu=$2;;
                --accel) accel=$2;;
                --timeout-sec) limit=$2;;
            esac
            shift 2;;
        --disposable-guest-ack) ack=1; shift;;
        *) usage;;
    esac
done
[[ "$ack" == 1 && -n "$kernel" && -n "$bin98" && -n "$bin99" &&
   -n "$evidence" && ( "$accel" == kvm || "$accel" == tcg ) &&
   "$limit" =~ ^[1-9][0-9]*$ && "$limit" -le 1800 ]] || usage
root=$(cd "$(dirname "$0")/.." && pwd)
runner="$root/scripts/run-disposable-link-guest.sh"
[[ -f "$runner" ]] || { echo 'BLOCKED T-106: T-104 runner missing' >&2; exit 77; }
# Use a fresh private evidence root; never overwrite another experiment.
mkdir -m 0700 -- "$evidence" 2>/dev/null || {
    echo 'BLOCKED T-106: evidence root must be new' >&2
    exit 77
}
result98=77 result99=77
for mode in t098 t099; do
    bin=$bin98
    [[ "$mode" == t099 ]] && bin=$bin99
    set +e
    bash "$runner" --mode "$mode" --kernel "$kernel" --binary "$bin" \
        --evidence-dir "$evidence/$mode" --qemu "$qemu" --accel "$accel" \
        --timeout-sec "$limit" --disposable-guest-ack \
        > "$evidence/$mode.console" 2>&1
    rc=$?
    set -e
    cat "$evidence/$mode.console"
    if [[ "$mode" == t098 ]]; then result98=$rc; else result99=$rc; fi
done
printf 'T-098 exit=%s\nT-099 exit=%s\n' "$result98" "$result99" > "$evidence/batch.summary"
if [[ "$result98" != 1 && "$result98" != 77 ]] ||
   [[ "$result99" != 1 && "$result99" != 77 ]]; then
    echo 'FAIL T-106: unexpected test driver exit; inspect preserved evidence' >&2
    exit 1
fi
if [[ "$result98" == 1 || "$result99" == 1 ]]; then
    echo 'EXPOSED/FAIL T-106: one or both disposable guest probes reported an exposure or invalid evidence' >&2
    exit 1
fi
echo 'BLOCKED/INCONCLUSIVE T-106: neither probe establishes Arcum protection; both need complete guest evidence' >&2
exit 77
