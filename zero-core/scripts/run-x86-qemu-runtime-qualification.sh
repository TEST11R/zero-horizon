#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 X86_64_KERNEL_IMAGE OUTPUT_DIR" >&2
    exit 2
fi

kernel=$(realpath "$1")
out=$(realpath -m "$2")
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
zero_core=$(CDPATH= cd -- "$here/.." && pwd)
qemu=qemu-system-x86_64
cc=x86_64-linux-gnu-gcc
runs=3
# The legacy arm-success fixture predates mandatory Guardian enrollment.
# The current default includes an exec-separated Guardian owner-death test
# followed by CP081/082 task-free identity cleanup.
modes="full-seal-init guardian-owner-death task-free-cleanup"
if printenv X86_QEMU_MODES >/dev/null 2>&1; then modes=$(printenv X86_QEMU_MODES); fi
lsm_list="lockdown,capability,landlock,yama,apparmor,bpf,ima,evm,zeromium"
if printenv X86_LSM_LIST >/dev/null 2>&1; then lsm_list=$(printenv X86_LSM_LIST); fi
if printenv QEMU_SYSTEM_X86_64 >/dev/null 2>&1; then qemu=$(printenv QEMU_SYSTEM_X86_64); fi
if printenv X86_CC >/dev/null 2>&1; then cc=$(printenv X86_CC); fi
if printenv E2E_RUNS >/dev/null 2>&1; then runs=$(printenv E2E_RUNS); fi

case "$runs" in ''|*[!0-9]*) echo "invalid E2E_RUNS=$runs" >&2; exit 2 ;; esac
[ "$runs" -gt 0 ] || { echo "E2E_RUNS must be positive" >&2; exit 2; }
command -v "$qemu" >/dev/null 2>&1
command -v "$cc" >/dev/null 2>&1
command -v cpio >/dev/null 2>&1
command -v gzip >/dev/null 2>&1
command -v timeout >/dev/null 2>&1
test -f "$kernel"
file "$kernel" | grep -q 'Linux kernel x86 boot executable bzImage' || {
    echo "kernel must be an x86-64 bzImage" >&2
    exit 1
}

make -C "$zero_core" -j2 BIN=bin-x86 CC="$cc" bin-x86/arcum-bpf-command-policy-guest
mkdir -p "$out"
tmp=$(mktemp -d "$out/.x86-qemu.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$tmp/root"
"$cc" -O2 -Wall -Wextra -Werror -static -o "$tmp/root/init" "$zero_core/tests/x86-qemu-init.c"
cp "$zero_core/bin-x86/arcum-bpf-command-policy-guest" "$tmp/root/arcum-bpf-command-policy-guest"
chmod 0755 "$tmp/root/init" "$tmp/root/arcum-bpf-command-policy-guest"
(cd "$tmp/root" && find . -print0 | sort -z | cpio --null -o -H newc 2>/dev/null | gzip -n -9 > "$tmp/initramfs.cpio.gz")

sha256sum "$kernel" "$zero_core/bin-x86/arcum-bpf-command-policy-guest" \
    "$tmp/root/init" "$tmp/initramfs.cpio.gz" > "$out/input-sha256.txt"

for mode in $modes; do
    case "$mode" in
        full-seal-init) marker=ZH044_X86_64_FULL_SEAL_INIT_PASS; init_arg=--full-seal-init ;;
        guardian-owner-death) marker=ZH065_GUARDIAN_OWNER_DEATH_REAPER_PASS; init_arg=--guardian-owner-death ;;
        guardian-primary-crash-partial-progress) marker=ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS; init_arg=--guardian-primary-crash-partial-progress ;;
        guardian-primary-crash-inflight-progress) marker=ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS; init_arg=--guardian-primary-crash-inflight-progress ;;
        guardian-primary-crash-inflight-exiting-progress) marker=ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS; init_arg=--guardian-primary-crash-inflight-exiting-progress ;;
        arm-success)
            echo "arm-success is obsolete: current production ARM requires an active Guardian; use guardian-owner-death" >&2
            exit 2
            ;;
        task-free-cleanup) marker=ZH081_X86_64_TASK_FREE_INVENTORY_CLEANUP_PASS; init_arg=--task-free-cleanup ;;
        task-free-capacity-cleanup) marker=ZH100_X86_64_TASK_FREE_FULL_CAPACITY_PASS; init_arg=--task-free-capacity-cleanup ;;
        task-free-concurrent-reaper) marker=ZH101_X86_64_TASK_FREE_DURING_REAPER_PASS; init_arg=--task-free-concurrent-reaper ;;
        task-free-capacity-primary-crash-after-signal) marker=ZH102_X86_64_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS; init_arg=--task-free-capacity-primary-crash-after-signal ;;
        supervisor-exit-cleanup) marker=ZH082_X86_64_SUPERVISOR_TASK_FREE_RETIRE_PASS; init_arg=--supervisor-exit-cleanup ;;
    esac
    for run in $(seq 1 "$runs"); do
        log="$out/$mode-run-$run.serial.log"
        timeout 240 "$qemu" -machine q35 -cpu max -smp 2 -m 2048 \
            -accel tcg,thread=multi -nographic -monitor none -no-reboot \
            -kernel "$kernel" -initrd "$tmp/initramfs.cpio.gz" \
            -append "console=ttyS0 earlyprintk=serial,ttyS0 loglevel=7 panic=-1 lsm=$lsm_list rdinit=/init -- $init_arg" \
            > "$log" 2>&1 || {
                echo "FAIL x86 $mode run $run; see $log" >&2
                tail -160 "$log" >&2
                exit 1
            }
        grep -q "$marker" "$log" || {
            echo "FAIL x86 marker missing: $mode run $run" >&2
            tail -160 "$log" >&2
            exit 1
        }
        if [ "$mode" = "task-free-cleanup" ] ||
           [ "$mode" = "task-free-capacity-cleanup" ] ||
           [ "$mode" = "task-free-concurrent-reaper" ] ||
           [ "$mode" = "task-free-capacity-primary-crash-after-signal" ]; then
            grep -q 'ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS' "$log" || {
                echo "FAIL x86 CP082 supervisor task_free retirement marker missing run $run" >&2
                tail -160 "$log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-owner-death" ]; then
            grep -q 'ZH065_GUARDIAN_REAPER_WORKER_PASS' "$log" || {
                echo "FAIL x86 Guardian owner-death reaper worker marker missing run $run" >&2
                tail -160 "$log" >&2
                exit 1
            }
            grep -q 'ZH066_GUARDIAN_STANDBY_CLEAN_EXIT' "$log" || {
                echo "FAIL x86 Guardian standby clean-exit marker missing run $run" >&2
                tail -160 "$log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-primary-crash-partial-progress" ]; then
            grep -q 'PASS CP067 pre-seeded progress state=2 slot=' "$log" || {
                echo "FAIL x86 CP067 accepted-progress slot was not seeded run $run" >&2; tail -120 "$log" >&2; exit 1;
            }
            grep -q 'ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS' "$log" || {
                echo "FAIL x86 CP067 standby did not skip accepted progress run $run" >&2; tail -120 "$log" >&2; exit 1;
            }
        fi
        if [ "$mode" = "guardian-primary-crash-inflight-progress" ]; then
            grep -q 'PASS CP067 pre-seeded progress state=1 slot=.*target_exiting=0' "$log" || {
                echo "FAIL x86 CP067 live INFLIGHT slot was not seeded run $run" >&2; tail -120 "$log" >&2; exit 1;
            }
            grep -q 'ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS' "$log" || {
                echo "FAIL x86 CP067 standby did not resume live INFLIGHT slot run $run" >&2; tail -120 "$log" >&2; exit 1;
            }
        fi
        if [ "$mode" = "guardian-primary-crash-inflight-exiting-progress" ]; then
            grep -q 'PASS CP067 pre-seeded progress state=1 slot=.*target_exiting=1' "$log" || {
                echo "FAIL x86 CP067 exiting INFLIGHT slot was not seeded run $run" >&2; tail -120 "$log" >&2; exit 1;
            }
            grep -q 'PASS CP067 task_free removed exiting workload identity and procfs entry before Guardian takeover' "$log" || {
                echo "FAIL x86 CP067 exiting workload was not auto-reaped before takeover run $run" >&2; tail -120 "$log" >&2; exit 1;
            }
            grep -q 'ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS' "$log" || {
                echo "FAIL x86 CP067 standby did not skip reaped INFLIGHT slot run $run" >&2; tail -120 "$log" >&2; exit 1;
            }
        fi
        if [ "$mode" = "task-free-capacity-primary-crash-after-signal" ]; then
            # The guest itself checks exact INFLIGHT and ACCEPTED progress,
            # full-capacity inventory retirement, and primary/standby exits.
            # Do not grep interleavable printk/user-console counter lines:
            # printk can split those diagnostics without changing test state.
            grep -q 'PASS CP102 primary returned after SIGKILL acceptance with selected full-capacity workload progress still INFLIGHT' "$log" || {
                echo "FAIL x86 CP102 primary never returned with INFLIGHT progress run $run" >&2; tail -160 "$log" >&2; exit 1;
            }
            grep -q 'PASS CP102 standby resumed interrupted full-capacity INFLIGHT slot and persisted ACCEPTED' "$log" || {
                echo "FAIL x86 CP102 standby did not resume INFLIGHT progress run $run" >&2; tail -160 "$log" >&2; exit 1;
            }
            grep -q 'ZH102_X86_64_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS' "$log" || {
                echo "FAIL x86 CP102 full-capacity failover guest assertions missing run $run" >&2; tail -160 "$log" >&2; exit 1;
            }
        fi
        if grep -aEq 'Kernel panic|BUG:|WARNING:.*workqueue' "$log"; then
            echo "FAIL kernel fault signature: $mode run $run" >&2
            exit 1
        fi
        gzip -n -9 -c "$log" > "$log.gz"
        sha256sum "$log" "$log.gz" >> "$out/input-sha256.txt"
        echo "PASS x86-64 $mode run $run"
    done
done
