#!/usr/bin/env bash
# T-106 safe regression: QEMU is a stub, never boot a real guest/BPF.
set -Eeuo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
batch="$root/scripts/run-disposable-link-batch.sh"
tmp=$(mktemp -d /tmp/arcum-t106-batch-test.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
printf 'dummy-kernel\n' > "$tmp/kernel"
printf 'int main(void){return 0;}\n' > "$tmp/guest.c"
"${CC:-gcc}" -static -Os "$tmp/guest.c" -o "$tmp/static" || exit 77
cat > "$tmp/fake-qemu" <<'FAKE'
#!/usr/bin/env bash
set -Eeuo pipefail
serial='' cmdline='' has_nic=0
while (($#)); do
    case "$1" in
        -serial) serial=${2#file:}; shift 2;;
        -append) cmdline=$2; shift 2;;
        -nic) [[ "$2" == none ]] && has_nic=1; shift 2;;
        -drive|-net|-netdev) exit 50;;
        *) shift;;
    esac
done
[[ "$has_nic" == 1 && -n "$serial" && "$cmdline" == *'-- --disposable-pid1'* ]] || exit 51
if [[ "${MOCK_NO_OUTPUT:-0}" == 1 ]]; then : > "$serial"; exit 0; fi
if [[ "$cmdline" == *'arcum.link_lifetime_disposable=1'* ]]; then
    printf '%s\n' 'LINK_LIFETIME_RESULT {"verdict":"EXPOSED_OWNER_LINK_FDS_CLOSED","preseal_ptrace_errno":0,"sealed_ptrace_errno":1,"owner_close_errno":0,"post_close_ptrace_errno":0,"pre_close_link_lookup_errno":0,"preseal_signal_errno":0,"sealed_signal_errno":1,"post_close_signal_errno":0,"link_lookup_errno":2,"link_id":9,"kill_link_id":10,"pre_close_kill_link_lookup_errno":0,"post_close_kill_link_lookup_errno":2}' > "$serial"
elif [[ "$cmdline" == *'arcum.link_pin_disposable=1'* ]]; then
    printf '%s\n' 'LINK_PIN_RESULT {"verdict":"INCONCLUSIVE_LINK_REMAINS_ATTACHED","preseal_ptrace_errno":0,"sealed_ptrace_errno":1,"pin_errno":0,"owner_close_errno":0,"pinned_ptrace_errno":1,"pinned_link_lookup_errno":0,"attacker_unpin_errno":0,"post_unpin_ptrace_errno":1,"post_unpin_link_lookup_errno":0,"preseal_signal_errno":0,"sealed_signal_errno":1,"pinned_signal_errno":1,"post_unpin_signal_errno":1,"link_id":9,"kill_link_id":10,"pinned_kill_link_lookup_errno":0,"post_unpin_kill_link_lookup_errno":0}' > "$serial"
else exit 52; fi
FAKE
chmod 0700 "$tmp/fake-qemu"
args=(--kernel "$tmp/kernel" --t098-bin "$tmp/static" --t099-bin "$tmp/static"
      --qemu "$tmp/fake-qemu" --accel tcg --timeout-sec 10 --disposable-guest-ack)
set +e
bash "$batch" "${args[@]}" --evidence-root "$tmp/mixed" > "$tmp/mixed.out" 2>&1
rc=$?
set -e
[[ "$rc" == 1 && -s "$tmp/mixed/t098/serial.log" && -s "$tmp/mixed/t099/serial.log" ]] || {
    cat "$tmp/mixed.out" >&2; echo 'FAIL T-106 did not execute BOTH simulated guests' >&2; exit 1;
}
grep -qx 'T-098 exit=1' "$tmp/mixed/batch.summary"
grep -qx 'T-099 exit=77' "$tmp/mixed/batch.summary"
set +e
MOCK_NO_OUTPUT=1 bash "$batch" "${args[@]}" --evidence-root "$tmp/none" > "$tmp/none.out" 2>&1
rc=$?
set -e
[[ "$rc" == 77 && -e "$tmp/none/t098/verification.log" && -e "$tmp/none/t099/verification.log" ]] || {
    echo 'FAIL T-106 missing evidence was promoted or a mode was skipped' >&2; exit 1;
}
set +e
bash "$batch" "${args[@]}" --evidence-root "$tmp/mixed" > "$tmp/reuse.out" 2>&1
rc=$?
set -e
[[ "$rc" == 77 ]] || { echo 'FAIL T-106 overwrote existing evidence root' >&2; exit 1; }
set +e
bash "$batch" --kernel "$tmp/kernel" --t098-bin "$tmp/static" --t099-bin "$tmp/static" \
    --evidence-root "$tmp/no-ack" --qemu "$tmp/fake-qemu" --accel tcg >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" == 2 && ! -e "$tmp/no-ack" ]] || { echo 'FAIL T-106 accepted missing disposable-guest consent' >&2; exit 1; }
echo 'PASS T-106 dual-guest batch: 4 safe mocked-QEMU assertions; both modes executed independently'
