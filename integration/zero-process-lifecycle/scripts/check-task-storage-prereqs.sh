#!/bin/sh
# Read-only host capability preflight. Does not load or attach BPF programs.
set -eu

kernel_release=$(uname -r)
btf=/sys/kernel/btf/vmlinux
uapi=/usr/include/linux/bpf.h
hooks="/usr/src/linux-headers-$kernel_release/include/linux/lsm_hook_defs.h"

printf 'Kernel: %s\n' "$kernel_release"
printf 'Architecture: %s\n' "$(uname -m)"

if [ ! -r "$btf" ]; then
    echo "BLOCKED: vmlinux BTF is unavailable at $btf" >&2
    exit 2
fi
if ! command -v strings >/dev/null 2>&1; then
    echo "BLOCKED: strings utility is unavailable" >&2
    exit 2
fi

required_btf_hooks='
bpf_lsm_task_alloc
bpf_lsm_task_free
bpf_lsm_ptrace_access_check
bpf_lsm_task_kill
bpf_lsm_bprm_check_security
'
btf_strings=$(strings "$btf")
for symbol in $required_btf_hooks; do
    if ! printf '%s\n' "$btf_strings" | grep -Fxq "$symbol"; then
        echo "BLOCKED: running vmlinux BTF lacks $symbol" >&2
        exit 3
    fi
    printf 'PASS: running vmlinux BTF contains %s\n' "$symbol"
done

if [ ! -r "$uapi" ]; then
    echo "BLOCKED: Linux BPF UAPI header is unavailable at $uapi" >&2
    exit 4
fi
grep -q 'BPF_MAP_TYPE_TASK_STORAGE' "$uapi" || {
    echo "BLOCKED: BPF_MAP_TYPE_TASK_STORAGE is missing from UAPI header" >&2
    exit 5
}
grep -q 'FN(task_storage_get, 156' "$uapi" || {
    echo "BLOCKED: task_storage_get helper ID is missing from UAPI header" >&2
    exit 5
}
grep -q 'FN(task_storage_delete, 157' "$uapi" || {
    echo "BLOCKED: task_storage_delete helper ID is missing from UAPI header" >&2
    exit 5
}
echo "PASS: UAPI header exposes TASK_STORAGE and task storage helpers 156/157"

if [ ! -r "$hooks" ]; then
    echo "PARTIAL: matching kernel LSM hook source header unavailable at $hooks"
else
    for hook in task_alloc task_free ptrace_access_check task_kill bprm_check_security; do
        if ! grep -Eq "LSM_HOOK\\([^,]+,[^,]+, $hook," "$hooks"; then
            echo "BLOCKED: kernel LSM hook header lacks $hook" >&2
            exit 6
        fi
        printf 'PASS: installed kernel LSM header declares %s\n' "$hook"
    done
fi

cat <<'NOTE'
PARTIAL ONLY: this preflight checks BTF symbols and installed headers. It does
not create a BPF map, load a BPF program, pass the kernel verifier, attach an
LSM hook, prove task-storage pidfd update semantics on this kernel, or test
fork/clone enforcement. Those require a separate disposable-kernel test.
NOTE
