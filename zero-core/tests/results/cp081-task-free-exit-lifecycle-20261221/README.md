# CP-081 — exact task-free inventory retirement

Date: 2026-12-21
Branch: `work/cp081-task-free-exit-lifecycle-20261221`
Base: CP-080 `5c7b52c0eaa119f2a00e8e381d45d5c5ce29509d`

## Result

Validated in the recorded QEMU TCG guest scope: **3/3 fresh AArch64 boots and 3/3 fresh x86_64 boots**.

CP-081 adds an independent, frozen-against-userspace BPF hash index keyed by exact `(task_struct.pid, task_struct.start_time)` and valued with the stable inventory slot. The successful `sched_process_fork` publication hook writes the fixed inventory record and then its identity index before releasing the in-flight admission count. Any publication failure leaves admission fail-closed. The `task_free` LSM hook no longer depends on TASK_STORAGE being readable at final task release: it resolves the exact identity, verifies PID/role/start_time against the inventory slot, preserves reaper-inflight/test-held progress, clears reaper progress before freeing the inventory slot, and removes the identity entry. Failed-fork paths continue to consume their pending ticket exactly once.

The Guardian-backed guest test exercised 33 successful task exits: one `CLONE_THREAD` pthread TID, 16 sequential fork/exit/reap children, and 16 high-fan-in children. It verified all 33 inventory identities disappeared, a simultaneously live sibling remained indexed, the in-flight admission count returned to zero, and the existing bounded reaper still found/signaled/reaped the supervisor and live workload. Each architecture passed three independent fresh boots with the dedicated CP081 marker.

## Build and regression

- `make -C zero-core -j2 bin/arcum-bpf-command-policy-guest`: PASS.
- `make -C zero-core -j2 test-portable`: PASS.
- `make -C integration/zero-process-lifecycle clean test`: PASS.
- `python3 zero-core/scripts/check-bpf-command-custody.py`: PASS.
- `python3 integration/zero-process-lifecycle/kernel-probe/check_bpf_command_enum.py --source integration/zero-process-lifecycle/kernel-probe/task_storage_spawn_probe.c`: PASS (36 distinct commands).
- AArch64 Oracle Linux 7.0.0-1017 QEMU TCG: 3/3 PASS.
- x86_64 Ubuntu 6.17.0-42 QEMU TCG: 3/3 PASS.
- `git diff --check`, runner shell syntax and Python syntax checks: PASS.

## Exact inputs and retained captures

`aarch64-inputs-source.txt` and `x86_64-inputs-source.txt` preserve the runner-generated SHA-256 records for the kernel, guest binaries, init/initramfs and serial captures. Six gzip-compressed serial logs are retained in this directory. `SHA256SUMS` covers every retained evidence artifact.

## Scope limits

This closes the tested successful-task-free inventory-retirement slice; it does not close all task lifecycle/reaper races, in-place Guardian restart, real reboot reconstruction, provider/host anti-rollback, physical power-loss, measured attestation, native hardware/KVM/Firecracker/jailer qualification, hostile hypervisor/provider-root resistance, broad distro/kernel coverage or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.
