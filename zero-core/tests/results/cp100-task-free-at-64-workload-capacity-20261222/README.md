# CP100 — task-free inventory retirement at the full workload-capacity boundary

**Result: PASS — 12/12 fresh QEMU TCG guest boots.**

CP081 had already verified retirement of one `CLONE_THREAD` TID, 16 sequential children and 16 high-fan-in children (33 exited identities), while preserving an active sibling. CP100 adds a separate test mode that starts with no earlier workload forks and holds the workload partition exactly at its 64-slot limit before releasing the child tasks.

## CP100 guest scenario

Each full-capacity guest run:

1. Starts the current production BPF/Guardian path, registers two independent supervisors, registers the Guardian, and arms.
2. Supervisor forks exactly 63 child workloads. Each child blocks on an inherited one-byte release pipe.
3. Supervisor forks one active sibling which remains alive and pauses.
4. The owner observes the stable pre-release inventory: all 64 workload partition slots are occupied; all 63 held child PIDs and the live sibling are present; the exact identity map contains 64 entries; no child has exited before the cut-point.
5. Only after the owner has checked that exact state does it send the release command. The supervisor releases the 63 children, waits for each successful exit, and reports completion.
6. The owner waits for all 63 `task_free` publications to disappear from the inventory and identity map, confirms the live sibling remains indexed, checks admission reservations have drained, then invokes the ordinary Guardian-backed bounded group reaper. It must reap the two supervisors and remaining live workload, and CP082 must retire both reserved supervisor slots.

The existing CP081 mode remains a distinct baseline and is run alongside CP100.

## Results

| Guest architecture | CP081 baseline task-free cleanup | CP100 full-capacity task-free cleanup |
|---|---:|---:|
| AArch64 Oracle 7.0.0-1017, QEMU TCG | 3/3 | 3/3 |
| x86_64 Ubuntu 6.17.0-42, QEMU TCG | 3/3 | 3/3 |

Every CP100 run emitted the exact full-occupancy marker `CP100_ALL_64_WORKLOADS_HELD live=64 fanin=63 exited_before=0`, verified all 64 inventory slots and identity entries, then emitted the child retirement, live sibling preservation, `ZH100_TASK_FREE_FULL_CAPACITY_PASS`, and `ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS` markers. Both QEMU matrices exited successfully, and an independent combined scan rechecked all 12 logs.

## Evidence files

- `aarch64/`: three compressed CP081 logs, three compressed CP100 logs and the AArch64 input/initramfs/serial hashes.
- `x86_64/`: three compressed CP081 logs, three compressed CP100 logs and the x86 kernel/binary/init/serial hashes.
- `source-sha256.txt`: kernel, guest binaries, guest source, both runners, x86 init and source-custody checker hashes.
- `regressions/`: final Zero Core full/portable log, clean native lifecycle log, exact BPF UAPI enum check and source-custody checker output.
- `SHA256SUMS`: integrity manifest for the evidence directory.

The initramfs images and raw serial logs are not committed; their hashes are retained in the per-architecture input manifest.

## Scope boundary

This is current-source kernel/BPF guest evidence under QEMU TCG on AArch64 and x86_64 kernels. It proves the recorded task-free inventory behavior at the full 64-workload occupancy boundary and in the stated CP081 baseline scenario. It does not prove native x86 hardware/KVM execution, physical power-loss recovery, host/provider anti-rollback, every PID/TID/namespace or signal/reaper race, independent kernel/BPF/LSM review, or a production protected Mini Horizon workload composition. ZH-015 and overall Zero Horizon remain PARTIAL.
