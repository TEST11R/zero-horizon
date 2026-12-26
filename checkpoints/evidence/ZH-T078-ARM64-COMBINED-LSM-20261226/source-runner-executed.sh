#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: $0 KERNEL_IMAGE ROOTFS_TEMPLATE_DIR OUTPUT_DIR" >&2
    exit 2
fi
kernel_image=$(realpath "$1")
rootfs_template=$(realpath "$2")
out=$(realpath -m "$3")
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
zero_core=$(CDPATH= cd -- "$script_dir/.." && pwd)
qemu=${QEMU_SYSTEM_AARCH64:-qemu-system-aarch64}
lsm_list=${BPF_GUEST_LSM_LIST:-capability,bpf,zeromium}

command -v "$qemu" >/dev/null 2>&1 || { echo "missing $qemu" >&2; exit 1; }
command -v cpio >/dev/null 2>&1 || { echo "missing cpio" >&2; exit 1; }
command -v gzip >/dev/null 2>&1 || { echo "missing gzip" >&2; exit 1; }
test -f "$kernel_image" || { echo "kernel image not found" >&2; exit 1; }
test -x "$rootfs_template/bin/busybox" || { echo "rootfs template must contain executable /bin/busybox" >&2; exit 1; }

make -C "$zero_core" bin/arcum-bpf-command-policy-guest
mkdir -p "$out"
sha256sum "$kernel_image" "$zero_core/bin/arcum-bpf-command-policy-guest" > "$out/input-sha256.txt"

modes=${BPF_GUEST_MODES:-"full-seal-init map-fd-custody guardian-lease-expiry stale-bpf-pin-recovery"}
runs=${BPF_GUEST_RUNS:-3}
case "$runs" in 1|2|3) ;; *) echo "BPF_GUEST_RUNS must be 1, 2 or 3" >&2; exit 2 ;; esac
for mode in $modes; do
    case "$mode" in
        full-seal-init) marker=ZH029_PRODUCTION_BPF_COMMAND_POLICY_PASS ;;
        arm-success) marker=ZH036_CONCURRENT_TASK_LIFECYCLE_PASS ;;
        lease-expiry) marker=ZH053_SUPERVISOR_LEASE_EXPIRY_PASS ;;
        held-fork-race) marker=ZH058_HELD_FORK_RACE_PASS ;;
        failed-fork-rollback) marker=ZH058_TASK_FREE_ROLLBACK_PASS ;;
        task-free-cleanup) marker=ZH081_TASK_FREE_INVENTORY_CLEANUP_PASS ;;
        task-free-capacity-cleanup) marker=ZH100_TASK_FREE_FULL_CAPACITY_PASS ;;
        task-free-concurrent-reaper) marker=ZH101_TASK_FREE_DURING_REAPER_PASS ;;
        task-free-capacity-primary-crash-after-signal) marker=ZH102_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS ;;
        supervisor-exit-cleanup) marker=ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS ;;
        pid-reuse-foreign) marker=ZH060_PID_REUSE_FOREIGN_SURVIVED_PASS ;;
        capacity-64) marker=ZH060_CAPACITY_64_PASS ;;
        two-supervisors) marker=ZH061_TWO_SUPERVISORS_PASS ;;
        supervisor-capacity-64) marker=ZH062_SUPERVISOR_CAPACITY_64_PASS ;;
        supervisor-publication-rollback) marker=ZH063_SUPERVISOR_PUBLICATION_ROLLBACK_PASS ;;
        owner-death-reaper-gap) marker=ZH064_OWNER_DEATH_NO_AUTOREAPER_GAP ;;
        guardian-owner-death) marker=ZH065_GUARDIAN_OWNER_DEATH_REAPER_PASS ;;
        guardian-lease-expiry) marker=ZH065_GUARDIAN_LEASE_EXPIRY_REAPER_PASS ;;
        guardian-primary-crash-failover) marker=ZH066_GUARDIAN_PRIMARY_CRASH_FAILOVER_PASS ;;
        guardian-primary-crash-partial-progress) marker=ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS ;;
        guardian-primary-crash-inflight-progress) marker=ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS ;;
        guardian-primary-crash-inflight-exiting-progress) marker=ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS ;;
        guardian-primary-crash-after-signal) marker=ZH073_SIGNAL_ACCEPTED_PROGRESS_INFLIGHT_PASS ;;
        guardian-primary-crash-progress-reset) marker=ZH091_NEW_WORKLOAD_PROGRESS_RESET_PASS ;;
        guardian-held-fork-progress-reset-race) marker=ZH094_GUARDIAN_CLOSE_DURING_PROGRESS_RESET_PASS ;;
        guardian-standby-crash-primary-active) marker=ZH068_PRIMARY_SURVIVED_STANDBY_CRASH_PASS ;;
        guardian-both-crash-expiry-failclosed) marker=ZH069_DUAL_GUARDIAN_LOSS_LEASE_FAIL_CLOSED_PASS ;;
        bounded-index-probe) marker=ZH059_BOUNDED_MAP_ITERATOR_KFUNC_PASS ;;
        map-fd-custody) marker=ZH071_MAP_FD_CUSTODY_PASS ;;
        stale-bpf-pin-recovery) marker=ZH087_STALE_BPF_PIN_RECOVERY_DENIED_PASS ;;
    esac
    boot_extra=
    if [ "$mode" = "stale-bpf-pin-recovery" ]; then
        boot_extra=' arcum.cp087-stale-pin-disposable=1'
    fi
    for run in 1 2 3; do
        [ "$run" -le "$runs" ] || continue
        work="$out/$mode-run-$run"
        rm -rf "$work"
        mkdir -p "$work/root"
        cp -a "$rootfs_template/." "$work/root/"
        cp "$zero_core/bin/arcum-bpf-command-policy-guest" "$work/root/bin/arcum-bpf-command-policy-guest"
        cat > "$work/root/init" <<INIT
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t securityfs securityfs /sys/kernel/security
echo '[Arcum Zero] $mode run $run'
/bin/arcum-bpf-command-policy-guest --$mode
rc=\$?
echo "[Arcum Zero] guest exit=\$rc"
/bin/busybox sync
/bin/busybox poweroff -f
sleep 1
exit "\$rc"
INIT
        chmod 755 "$work/root/init"
        (cd "$work/root" && find . -print0 | sort -z | cpio --null -o -H newc 2>/dev/null | gzip -n -9 > "$work/initramfs.cpio.gz")
        qemu_rc=0
        timeout 120 "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 \
            -nographic -monitor none -no-reboot -kernel "$kernel_image" \
            -initrd "$work/initramfs.cpio.gz" \
            -append "console=ttyAMA0 earlycon=pl011,0x9000000 lsm=$lsm_list rdinit=/init panic=-1$boot_extra" \
            > "$work/serial.log" 2>&1 || qemu_rc=$?
        if [ "$qemu_rc" -ne 0 ]; then
            if [ "$qemu_rc" -eq 1 ] &&
               grep -q '\[Arcum Zero\] guest exit=0' "$work/serial.log" &&
               grep -q 'reboot: Power down' "$work/serial.log"; then
                echo "INFO $mode run $run: QEMU returned 1 after successful guest power-down"
            else
                echo "FAIL $mode run $run: QEMU exit=$qemu_rc without verified clean guest power-down" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            fi
        fi
        grep -q "$marker" "$work/serial.log" || {
            echo "FAIL $mode run $run; see $work/serial.log" >&2
            tail -100 "$work/serial.log" >&2
            exit 1
        }
        if [ "$mode" = "stale-bpf-pin-recovery" ]; then
            grep -q 'PASS CP087 stale pinned BPF map remains intact after fail-closed recovery denial' "$work/serial.log" || {
                echo "FAIL CP087 stale map preservation assertion missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP087 empty pre-existing BPF namespace is rejected without adoption' "$work/serial.log" || {
                echo "FAIL CP087 empty namespace denial assertion missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "map-fd-custody" ]; then
            grep -q 'PASS CP071 pre-opened, duplicated and SCM_RIGHTS-transferred BPF map FDs denied after ARM; pinned-map rediscovery, map create and pin denied; owner map lookup retained' "$work/serial.log" || {
                echo "FAIL CP071 descriptor custody assertions missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP072 live Guardian unregister rejected with EBUSY' "$work/serial.log" || {
                echo "FAIL CP072 live Guardian unregister check missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH072_PREARM_GUARDIAN_REPLACEMENT_PASS' "$work/serial.log" || {
                echo "FAIL CP072 pre-ARM dead Guardian replacement missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH072_POSTARM_GUARDIAN_REPLACEMENT_DENIED_PASS' "$work/serial.log" || {
                echo "FAIL CP072 post-ARM Guardian replacement denial missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-held-fork-progress-reset-race" ]; then
            grep -q 'PASS CP094 task_alloc is paused after admission CAS and before progress reset' "$work/serial.log" || {
                echo "FAIL CP094 task_alloc did not pause at the pre-reset injection point run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP094 Guardian closed admission while the ticket was held; stale ACCEPTED progress remained unchanged' "$work/serial.log" || {
                echo "FAIL CP094 Guardian close did not observe a held admission ticket with stale progress run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP094 Guardian drain waited for task_alloc publication, then reaped both supervisor and workload' "$work/serial.log" || {
                echo "FAIL CP094 Guardian drain did not include the newly admitted workload run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL CP094 Guardian reaper did not report two matched/signalled tasks run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "held-fork-race" ]; then
            grep -q 'PASS real task_alloc held after reservation: closed=0 in_flight=1' "$work/serial.log" || {
                echo "FAIL held-fork in-flight reservation marker missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH056_ADMISSION_DRAIN_PASS' "$work/serial.log" || {
                echo "FAIL held-fork closed-and-drained assertion missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL held-fork bounded index did not validate/reap exactly two protected tasks run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "lease-expiry" ]; then
            grep -q 'ZH055_AUTO_GROUP_TEARDOWN_PASS' "$work/serial.log" || {
                echo "FAIL automatic group teardown marker missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH054_OWNER_DESCENDANT_TEARDOWN_PASS' "$work/serial.log" || {
                echo "FAIL owner descendant teardown marker missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH056_ADMISSION_DRAIN_PASS' "$work/serial.log" || {
                echo "FAIL admission drain marker missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL expiry did not use the 128-slot bounded index or reap exactly two live members run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "failed-fork-rollback" ]; then
            grep -qE 'bounded task index scanned=258 .*matched=1 signaled=1 failed=0' "$work/serial.log" || {
                echo "FAIL failed-fork rollback reaper did not bound its scan or reap only the supervisor run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi

        if [ "$mode" = "pid-reuse-foreign" ]; then
            grep -q 'PASS exited protected workload PID was reused by a new untracked owner child' "$work/serial.log" || {
                echo "FAIL PID reuse negative-control setup missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS bounded reaper skipped reused PID because workload start_time did not match' "$work/serial.log" || {
                echo "FAIL bounded reaper did not preserve reused foreign PID run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=1 signaled=1 failed=0' "$work/serial.log" || {
                echo "FAIL PID reuse reaper did not signal only the original supervisor run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "capacity-64" ]; then
            grep -q 'PASS all 64 workload slots published/reaped; 65th fork denied with EPERM' "$work/serial.log" || {
                echo "FAIL 64-slot capacity or 65th admission denial missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS full inventory scan skipped 64 reaped workload entries and reaped only the supervisor' "$work/serial.log" || {
                echo "FAIL bounded inventory did not preserve full capacity stale-slot behavior run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=1 signaled=1 failed=0' "$work/serial.log" || {
                echo "FAIL capacity-64 reaper did not scan fixed inventory or reap only supervisor run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "two-supervisors" ]; then
            grep -q 'PASS two distinct supervisors enrolled and each published a workload' "$work/serial.log" || {
                echo "FAIL two-supervisor enrollment/publication missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS bounded reaper validated both supervisor slots and reaped both workloads' "$work/serial.log" || {
                echo "FAIL bounded reaper did not process both supervisor slots run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=4 signaled=4 failed=0' "$work/serial.log" || {
                echo "FAIL two-supervisor reaper did not signal exactly four protected tasks run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "supervisor-capacity-64" ]; then
            grep -q 'PASS 64 supervisor slots enrolled; supervisor enrollment 65 rejected with E2BIG' "$work/serial.log" || {
                echo "FAIL full supervisor capacity/65th rejection missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS all 64 distinct supervisor inventory slots authorized and armed' "$work/serial.log" || {
                echo "FAIL all 64 supervisor inventory slots were not authorized run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=64 signaled=64 failed=0' "$work/serial.log" || {
                echo "FAIL bounded reaper did not signal/reap all 64 supervisor slots run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "supervisor-publication-rollback" ]; then
            grep -q 'PASS CP063 TASK_STORAGE update failure leaves PENDING task and empty inventory' "$work/serial.log" || {
                echo "FAIL CP063 TASK_STORAGE failure rollback missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP063 inventory update failure atomically rolls TASK_STORAGE back to PENDING' "$work/serial.log" || {
                echo "FAIL CP063 inventory failure rollback missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP063 failed rollback leaves an unindexed supervisor record and ARM blocked' "$work/serial.log" || {
                echo "FAIL CP063 rollback-failure fail-closed state missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP063 retry repairs partial supervisor record once; repeated authorization is idempotent and ARM succeeds' "$work/serial.log" || {
                echo "FAIL CP063 partial-record repair/idempotency missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -qE 'bounded task index scanned=258 .*matched=1 signaled=1 failed=0' "$work/serial.log" || {
                echo "FAIL CP063 reaper did not reap exactly one supervisor run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-owner-death" ]; then
            grep -q 'PASS CP065 broker owner exited after ARM with Guardian attached' "$work/serial.log" || {
                echo "FAIL CP065 owner did not exit with Guardian attached run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP065 broker owner denied SIGKILL and pidfd_send_signal against both registered Guardians after ARM' "$work/serial.log" || {
                echo "FAIL CP065 broker owner can terminate registered Guardian run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP065 unrelated process denied BPF lookup, iterator creation and SIGKILL against both Guardians after ARM' "$work/serial.log" || {
                echo "FAIL CP065 unrelated process gained Guardian-only BPF command authority run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP065 exec-separated Guardian killed/reaped supervisor and workload after broker owner death' "$work/serial.log" || {
                echo "FAIL CP065 Guardian did not reap both pre-existing tasks run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "task-free-capacity-primary-crash-after-signal" ]; then
            grep -q 'PASS CP102 pre-ARM full-capacity workload set created; signal-acceptance hold seeded slot=' "$work/serial.log" || {
                echo "FAIL CP102 did not seed a real workload INFLIGHT hold before ARM run $run" >&2; tail -160 "$work/serial.log" >&2; exit 1;
            }
            grep -q 'bounded task index scanned=258 storage=68 group=68 role=68 lifecycle=68 revoked=2 identity=68 matched=66 signaled=65 failed=1' "$work/serial.log" || {
                echo "FAIL CP102 primary did not prove the exact single accepted-signal interruption at full occupancy run $run" >&2; tail -160 "$work/serial.log" >&2; exit 1;
            }
            grep -q 'PASS CP102 primary returned after SIGKILL acceptance with selected full-capacity workload progress still INFLIGHT' "$work/serial.log" || {
                echo "FAIL CP102 primary did not stop in the accepted-signal/INFLIGHT window run $run" >&2; tail -160 "$work/serial.log" >&2; exit 1;
            }
            grep -q 'PASS CP102 standby resumed interrupted full-capacity INFLIGHT slot and persisted ACCEPTED' "$work/serial.log" || {
                echo "FAIL CP102 standby did not complete the interrupted full-capacity slot run $run" >&2; tail -160 "$work/serial.log" >&2; exit 1;
            }
            grep -q 'arcum-guardian-standby: failover revoke complete matched=66 signaled=66 failed=0' "$work/serial.log" || {
                echo "FAIL CP102 standby did not reaper-complete all 66 protected members run $run" >&2; tail -160 "$work/serial.log" >&2; exit 1;
            }
        fi
        if [ "$mode" = "guardian-primary-crash-after-signal" ]; then
            grep -q 'PASS CP073 primary returned after SIGKILL acceptance while workload progress remained INFLIGHT' "$work/serial.log" || {
                echo "FAIL CP073 primary did not expose the signal/ACCEPTED interruption window run $run" >&2
                tail -140 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP073 standby resumed INFLIGHT slot and persisted ACCEPTED after primary death' "$work/serial.log" || {
                echo "FAIL CP073 standby did not complete interrupted slot run $run" >&2
                tail -140 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'arcum-guardian-standby: failover revoke complete matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL CP073 standby did not complete exactly two protected revocations run $run" >&2
                tail -140 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH073_SIGNAL_ACCEPTED_PROGRESS_INFLIGHT_PASS' "$work/serial.log" || {
                echo "FAIL CP073 actual signal interruption marker missing run $run" >&2
                tail -140 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-primary-crash-inflight-exiting-progress" ]; then
            grep -q 'PASS CP067 pre-seeded progress state=1 slot=.*target_exiting=1' "$work/serial.log" || {
                echo "FAIL CP067 exiting INFLIGHT slot was not seeded run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP067 exiting workload auto-reaped before Guardian takeover' "$work/serial.log" || {
                echo "FAIL CP067 exiting workload was not auto-reaped before takeover run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'arcum-guardian-standby: failover revoke complete matched=1 signaled=1 failed=0' "$work/serial.log" || {
                echo "FAIL CP067 standby did not safely skip the reaped INFLIGHT target run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS' "$work/serial.log" || {
                echo "FAIL CP067 reaped-target marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-primary-crash-inflight-progress" ]; then
            grep -q 'PASS CP067 pre-seeded progress state=1 slot=.*target_exiting=0' "$work/serial.log" || {
                echo "FAIL CP067 INFLIGHT progress state was not seeded run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'arcum-guardian-standby: failover revoke complete matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL CP067 standby did not recover INFLIGHT exiting target run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS' "$work/serial.log" || {
                echo "FAIL CP067 INFLIGHT recovery marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-primary-crash-partial-progress" ]; then
            grep -q 'PASS CP067 pre-seeded progress state=2 slot=' "$work/serial.log" || {
                echo "FAIL CP067 accepted-progress slot was not seeded before ARM run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'arcum-guardian-standby: failover revoke complete matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL CP067 standby did not resume around accepted progress run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS' "$work/serial.log" || {
                echo "FAIL CP067 partial-progress failover marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-primary-crash-failover" ]; then
            grep -q 'PASS CP066 both Guardians registered in frozen slots before ARM' "$work/serial.log" || {
                echo "FAIL CP066 dual Guardian slots were not registered before ARM run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP066 primary Guardian self-crashed after ARM' "$work/serial.log" || {
                echo "FAIL CP066 primary Guardian did not actually self-crash run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'arcum-guardian-standby: primary pidfd event ready=' "$work/serial.log" || {
                echo "FAIL CP066 standby did not detect primary pidfd death run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'arcum-guardian-standby: failover revoke complete matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL CP066 standby did not reap both protected members run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH066_GUARDIAN_PRIMARY_CRASH_FAILOVER_PASS' "$work/serial.log" || {
                echo "FAIL CP066 failover completion marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-standby-crash-primary-active" ]; then
            grep -q 'PASS CP068 standby Guardian self-crashed while primary remained active' "$work/serial.log" || {
                echo "FAIL CP068 standby did not self-crash while primary was active run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'arcum-guardian: revoke complete reason=owner-dead matched=2 signaled=2 failed=0' "$work/serial.log" || {
                echo "FAIL CP068 primary did not reap both protected members after owner death run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH068_PRIMARY_REAPER_AFTER_STANDBY_LOSS_PASS' "$work/serial.log" || {
                echo "FAIL CP068 primary Guardian reaper marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH068_PRIMARY_SURVIVED_STANDBY_CRASH_PASS' "$work/serial.log" || {
                echo "FAIL CP068 standby-loss completion marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-both-crash-expiry-failclosed" ]; then
            grep -q 'PASS CP069 both Guardians self-crashed after ARM' "$work/serial.log" || {
                echo "FAIL CP069 both Guardians did not self-crash after ARM run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP069 expired supervisor fork denied with EPERM while existing workload remained alive' "$work/serial.log" || {
                echo "FAIL CP069 expired lease did not deny new supervisor admission while preserving existing workload run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH069_DUAL_GUARDIAN_LOSS_LEASE_FAIL_CLOSED_PASS' "$work/serial.log" || {
                echo "FAIL CP069 dual-Guardian-loss marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP070 frozen Guardian slots reject post-ARM re-enrollment with EPERM' "$work/serial.log" || {
                echo "FAIL CP070 post-ARM Guardian re-enrollment was not denied run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'ZH070_GUARDIAN_REENROLLMENT_FROZEN_PASS' "$work/serial.log" || {
                echo "FAIL CP070 Guardian re-enrollment marker missing run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "guardian-lease-expiry" ]; then
            grep -q 'PASS CP065 exec-separated Guardian lease-expiry path killed/reaped supervisor and workload' "$work/serial.log" || {
                echo "FAIL CP065 Guardian lease-expiry path did not reap group run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'lease deadline reached without owner pidfd readiness' "$work/serial.log" || {
                echo "FAIL CP065 Guardian did not wait for fixed lease expiry run $run" >&2
                tail -120 "$work/serial.log" >&2
                exit 1
            }
        fi
        if [ "$mode" = "owner-death-reaper-gap" ]; then
            grep -q 'PASS CP064 broker/owner process exited after arming' "$work/serial.log" || {
                echo "FAIL CP064 owner process exit boundary missing run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'PASS CP064 supervisor post-expiry fork denied with EPERM' "$work/serial.log" || {
                echo "FAIL CP064 lease did not deny the post-expiry fork run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
            grep -q 'OBSERVED GAP: existing supervisor and workload remained alive after owner exit and lease expiry; no independent reaper ran' "$work/serial.log" || {
                echo "FAIL CP064 owner-death reaper gap was not reproduced run $run" >&2
                tail -100 "$work/serial.log" >&2
                exit 1
            }
        fi
        if grep -aEq 'Kernel panic|BUG:|WARNING:.*workqueue' "$work/serial.log"; then
            echo "FAIL kernel fault signature in $mode run $run" >&2
            exit 1
        fi
        gzip -n -9 -c "$work/serial.log" > "$work/serial.log.gz"
        sha256sum "$work/initramfs.cpio.gz" "$work/serial.log" "$work/serial.log.gz" >> "$out/input-sha256.txt"
        echo "PASS $mode run $run"
    done
done
