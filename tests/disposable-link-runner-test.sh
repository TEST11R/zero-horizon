#!/usr/bin/env bash
# T-104 safe runner test: QEMU is a stub, no guest/BPF execution occurs.
set -Eeuo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
runner="$root/scripts/run-disposable-link-guest.sh"
tmp=$(mktemp -d /tmp/arcum-t104-runner-test.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
printf 'not a bootable kernel: stub only\n' > "$tmp/kernel"
printf 'int main(void) { return 0; }\n' > "$tmp/guest.c"
"${CC:-gcc}" -static -O2 "$tmp/guest.c" -o "$tmp/guest" || {
    echo 'BLOCKED T-104: cannot build static test fixture' >&2; exit 77;
}
cat > "$tmp/fake-qemu" <<'FAKE'
#!/usr/bin/env bash
set -Eeuo pipefail
serial='' cmdline='' has_nic=0 has_defaults=0
while (( $# )); do
    case "$1" in
        -serial) serial=${2#file:}; shift 2;;
        -append) cmdline=$2; shift 2;;
        -nic) [[ "$2" == none ]] && has_nic=1; shift 2;;
        -nodefaults) has_defaults=1; shift;;
        -drive|-net|-netdev) exit 51;;
        *) shift;;
    esac
done
[[ -n "$serial" && "$has_nic" == 1 && "$has_defaults" == 1 &&
   "$cmdline" == *'-- --disposable-pid1'* ]] || exit 52
case "${MOCK_MODE:-}" in
    t098)
        [[ "$cmdline" == *'arcum.link_lifetime_disposable=1'* ]] || exit 53
        printf '%s\n' 'LINK_LIFETIME_RESULT {"verdict":"EXPOSED_KILL_LINK_GONE_OTHER_SIGNAL_BARRIER","preseal_ptrace_errno":0,"sealed_ptrace_errno":1,"owner_close_errno":0,"post_close_ptrace_errno":1,"pre_close_link_lookup_errno":0,"preseal_signal_errno":0,"sealed_signal_errno":1,"post_close_signal_errno":1,"link_lookup_errno":0,"link_id":9,"kill_link_id":10,"pre_close_kill_link_lookup_errno":0,"post_close_kill_link_lookup_errno":2}' > "$serial";;
    t099)
        [[ "$cmdline" == *'arcum.link_pin_disposable=1'* ]] || exit 54
        printf '%s\n' 'LINK_PIN_RESULT {"verdict":"INCONCLUSIVE_LINK_REMAINS_ATTACHED","preseal_ptrace_errno":0,"sealed_ptrace_errno":1,"pin_errno":0,"owner_close_errno":0,"pinned_ptrace_errno":1,"pinned_link_lookup_errno":0,"attacker_unpin_errno":0,"post_unpin_ptrace_errno":1,"post_unpin_link_lookup_errno":0,"preseal_signal_errno":0,"sealed_signal_errno":1,"pinned_signal_errno":1,"post_unpin_signal_errno":1,"link_id":9,"kill_link_id":10,"pinned_kill_link_lookup_errno":0,"post_unpin_kill_link_lookup_errno":0}' > "$serial";;
    t112_ok|t112_lost|t112_swap|t112_rename|t112_rmdir|t112_visible|t112_hidden|t112_bpf_visible|t112_forked|t112_dirty_fd|t112_preseal_denied)
        [[ "$cmdline" == *'arcum.link_retain_disposable=1'* ]] || exit 56
        printf '%s\n' 'LINK_RETAIN_RESULT {"verdict":"RETAINED_ATTACKS_DENIED","preseal_ptrace_errno":0,"sealed_ptrace_errno":1,"owner_close_errno":0,"unlink_errno":1,"preseal_rename_errno":0,"preseal_rmdir_errno":0,"rename_errno":1,"rmdir_errno":1,"mount_errno":1,"umount_errno":1,"umount2_errno":1,"detach_errno":1,"post_ptrace_errno":1,"post_lookup_errno":0,"post_kill_lookup_errno":0,"link_id":101,"kill_link_id":102}' > "$serial"
        if [[ "${MOCK_MODE:-}" == t112_rename ]]; then
            sed -i 's/"rename_errno":1/"rename_errno":0/' "$serial"
        elif [[ "${MOCK_MODE:-}" == t112_rmdir ]]; then
            sed -i 's/"rmdir_errno":1/"rmdir_errno":0/' "$serial"
        fi
        if [[ "${MOCK_MODE:-}" == t112_lost ]]; then
            printf '%s\n' 'LINK_INVENTORY_RESULT {"before_checked":true,"after_checked":true,"before_ids":[101,102,103,104,105,106,107,108],"after_ids":[101,102,103,104,105,106,107,0],"before_program_ids":[201,202,203,204,205,206,207,208],"after_program_ids":[201,202,203,204,205,206,207,208],"before_errno":[0,0,0,0,0,0,0,0],"after_errno":[0,0,0,0,0,0,0,2],"after_id_lookup_errno":[0,0,0,0,0,0,0,-1]}' >> "$serial"
        elif [[ "${MOCK_MODE:-}" == t112_swap ]]; then
            printf '%s\n' 'LINK_INVENTORY_RESULT {"before_checked":true,"after_checked":true,"before_ids":[101,102,103,104,105,106,107,108],"after_ids":[101,102,103,104,105,106,107,108],"before_program_ids":[201,202,203,204,205,206,207,208],"after_program_ids":[201,202,203,204,205,206,207,999],"before_errno":[0,0,0,0,0,0,0,0],"after_errno":[0,0,0,0,0,0,0,0],"after_id_lookup_errno":[0,0,0,0,0,0,0,0]}' >> "$serial"
        else
            printf '%s\n' 'LINK_INVENTORY_RESULT {"before_checked":true,"after_checked":true,"before_ids":[101,102,103,104,105,106,107,108],"after_ids":[101,102,103,104,105,106,107,108],"before_program_ids":[201,202,203,204,205,206,207,208],"after_program_ids":[201,202,203,204,205,206,207,208],"before_errno":[0,0,0,0,0,0,0,0],"after_errno":[0,0,0,0,0,0,0,0],"after_id_lookup_errno":[0,0,0,0,0,0,0,0]}' >> "$serial"
        fi
        if [[ "${MOCK_MODE:-}" == t112_visible ]]; then
            printf '%s\n' 'ROOT_DISCOVERY_RESULT {"checked":true,"protected_child_alive":true,"separate_root_process":true,"fresh_exec_process":true,"observer_fd_clean":true,"preseal_root_checked":true,"preseal_pid_enum_errno":0,"preseal_status_read_errno":0,"preseal_task_dir_errno":0,"preseal_fd_dir_errno":0,"preseal_exe_link_errno":0,"pid_enum_errno":0,"status_read_errno":0,"task_dir_errno":0,"fd_dir_errno":13,"exe_link_errno":13,"pin_dir_enum_errno":0,"arcum_pin_names_found":8,"known_pin_open_errno":0,"link_list_errno":0,"link_open_errno":0}' >> "$serial"
        elif [[ "${MOCK_MODE:-}" == t112_bpf_visible ]]; then
            printf '%s\n' 'ROOT_DISCOVERY_RESULT {"checked":true,"protected_child_alive":true,"separate_root_process":true,"fresh_exec_process":true,"observer_fd_clean":true,"preseal_root_checked":true,"preseal_pid_enum_errno":0,"preseal_status_read_errno":0,"preseal_task_dir_errno":0,"preseal_fd_dir_errno":0,"preseal_exe_link_errno":0,"pid_enum_errno":13,"status_read_errno":13,"task_dir_errno":13,"fd_dir_errno":13,"exe_link_errno":13,"pin_dir_enum_errno":13,"arcum_pin_names_found":0,"known_pin_open_errno":0,"link_list_errno":0,"link_open_errno":0}' >> "$serial"
        elif [[ "${MOCK_MODE:-}" == t112_forked ]]; then
            printf '%s\n' 'ROOT_DISCOVERY_RESULT {"checked":true,"protected_child_alive":true,"separate_root_process":true,"fresh_exec_process":false,"observer_fd_clean":true,"preseal_root_checked":true,"preseal_pid_enum_errno":0,"preseal_status_read_errno":0,"preseal_task_dir_errno":0,"preseal_fd_dir_errno":0,"preseal_exe_link_errno":0,"pid_enum_errno":0,"status_read_errno":0,"task_dir_errno":0,"fd_dir_errno":13,"exe_link_errno":13,"pin_dir_enum_errno":0,"arcum_pin_names_found":8,"known_pin_open_errno":0,"link_list_errno":0,"link_open_errno":0}' >> "$serial"
        elif [[ "${MOCK_MODE:-}" == t112_hidden ||
                  "${MOCK_MODE:-}" == t112_dirty_fd ||
                  "${MOCK_MODE:-}" == t112_preseal_denied ]]; then
            printf '%s\n' 'ROOT_DISCOVERY_RESULT {"checked":true,"protected_child_alive":true,"separate_root_process":true,"fresh_exec_process":true,"observer_fd_clean":true,"preseal_root_checked":true,"preseal_pid_enum_errno":0,"preseal_status_read_errno":0,"preseal_task_dir_errno":0,"preseal_fd_dir_errno":0,"preseal_exe_link_errno":0,"pid_enum_errno":13,"status_read_errno":13,"task_dir_errno":13,"fd_dir_errno":13,"exe_link_errno":13,"pin_dir_enum_errno":13,"arcum_pin_names_found":0,"known_pin_open_errno":13,"link_list_errno":13,"link_open_errno":-1}' >> "$serial"
        fi
        if [[ "${MOCK_MODE:-}" == t112_dirty_fd ]]; then
            sed -i 's/"observer_fd_clean":true/"observer_fd_clean":false/' "$serial"
        elif [[ "${MOCK_MODE:-}" == t112_preseal_denied ]]; then
            sed -i 's/"preseal_status_read_errno":0/"preseal_status_read_errno":13/' "$serial"
        fi
        ;;
    empty) : > "$serial";;
    *) exit 55;;
esac
FAKE
chmod 0700 "$tmp/fake-qemu"
count=0
try_run() {
    local mode=$1 tag=$2 dir=$3 expected=$4
    set +e
    MOCK_MODE="$tag" bash "$runner" --mode "$mode" \
        --kernel "$tmp/kernel" --binary "$tmp/guest" \
        --evidence-dir "$tmp/$dir" --qemu "$tmp/fake-qemu" \
        --accel tcg --timeout-sec 10 --disposable-guest-ack \
        > "$tmp/$dir.out" 2>&1
    local rc=$?
    set -e
    [[ "$rc" == "$expected" ]] || {
        cat "$tmp/$dir.out" >&2
        echo "FAIL T-104 $tag expected $expected, got $rc" >&2
        exit 1
    }
    count=$((count+1))
}
try_run t098 t098 exposed 1
grep -q 'EXPOSED T-098' "$tmp/exposed/verification.log"
[[ -s "$tmp/exposed/serial.log" && -s "$tmp/exposed/source-sha256.txt" ]]
try_run t099 t099 inconclusive 77
try_run t112 t112_ok eight_intact 77
try_run t112 t112_visible root_visible 1
grep -q 'VISIBLE T-118' "$tmp/root_visible/root-visibility-verification.log"
try_run t112 t112_hidden root_hidden 77
grep -q 'INCONCLUSIVE T-118' "$tmp/root_hidden/root-visibility-verification.log"
try_run t112 t112_bpf_visible bpf_visible 1
grep -q 'VISIBLE T-118' "$tmp/bpf_visible/root-visibility-verification.log"
try_run t112 t112_forked fork_only 77
grep -q 'BLOCKED T-119' "$tmp/fork_only/root-visibility-verification.log"
try_run t112 t112_dirty_fd dirty_fd 77
grep -q 'BLOCKED T-119' "$tmp/dirty_fd/root-visibility-verification.log"
try_run t112 t112_preseal_denied false_baseline 77
grep -q 'BLOCKED T-119' "$tmp/false_baseline/root-visibility-verification.log"
grep -q 'INCONCLUSIVE T-114' "$tmp/eight_intact/inventory-verification.log"
try_run t112 t112_lost eight_lost 1
try_run t112 t112_swap eight_swapped 1
try_run t112 t112_rename rename_exposed 1
grep -q 'EXPOSED T-115: guest root could rename/rmdir' "$tmp/rename_exposed/verification.log"
try_run t112 t112_rmdir rmdir_exposed 1
grep -q 'EXPOSED T-115: guest root could rename/rmdir' "$tmp/rmdir_exposed/verification.log"
grep -q 'EXPOSED T-114: BPF enforcement program changed under retained link ID: deny-bpf' "$tmp/eight_swapped/inventory-verification.log"
grep -q 'EXPOSED T-113: Arcum pinned BPF hooks disappeared: deny-bpf' "$tmp/eight_lost/inventory-verification.log"
grep -q 'INCONCLUSIVE T-099' "$tmp/inconclusive/verification.log"
try_run t098 empty missing 77
grep -q 'BLOCKED T-098' "$tmp/missing/verification.log"
# Reusing evidence directory must not overwrite the earlier run.
try_run t098 t098 exposed 77
# This call also requires two independent opt-ins: the command-line flag
# and the guest kernel cmdline token built into the private VM invocation.
set +e
bash "$runner" --mode t098 --kernel "$tmp/kernel" --binary "$tmp/guest" \
    --evidence-dir "$tmp/no-ack" --qemu "$tmp/fake-qemu" \
    --accel tcg --timeout-sec 10 >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" == 2 && ! -e "$tmp/no-ack" ]] || { echo 'FAIL T-104 accepted missing safety acknowledgment' >&2; exit 1; }
count=$((count+1))
echo "PASS T-104 diskless disposable runner: $count stub safety/evidence classifications, no real QEMU/BPF"
