# Zero-Horizon Checkpoint — ZH-CP-060

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: `integration/mini-horizon-v2-import` (unchanged)
Active work branch: `work/cp060-pid-reuse`
CP-059 engineering commit: `c7991654855f60eee31ae0b9f2b775959edc06bc`
CP-060: `17ba1c64e8ca5e5b18957770f045d78cd4a6c756`

## CP-060 qualification

CP-060 adds two negative controls for the CP-059 bounded 128-slot group inventory. No production BPF/reaper logic was changed.

- PID reuse: a protected workload exits and is reaped; the test forces an untracked owner child to reuse the exact numeric PID by rewinding the disposable guest's `/proc/sys/kernel/ns_last_pid`. The new child answers a pipe heartbeat after lease expiry. The bounded reaper rejects the stale workload entry by start-time mismatch and signals only the supervisor.
- Capacity edge: the supervisor successfully publishes 64 workload admissions, waits/reaps all 64, and confirms admission 65 is denied with `EPERM`. Expiry scans the whole fixed array, skips all 64 retired entries and signals only the supervisor.
- The two-pass reaper remains fixed at 258 iterator callbacks. Both tests require exact expected task counts, zero signal failures, drain success and guest exit 0.

## Validation

Oracle `7.0.0-1017-oracle` AArch64 QEMU TCG:

- PID reuse foreign-process negative control: 3/3 fresh boots.
- 64-slot capacity / 65th admission denial: 3/3.
- Combined CP-060 edge matrix: **6/6 fresh guest boots passed**.
- Every PID-reuse run shows the retired numeric PID was reused, a post-reaper heartbeat succeeded, and exactly the supervisor was signaled.
- Every capacity run shows 64 admissions published/reaped, admission 65 denied, 258 iterator callbacks, one matching supervisor, one accepted SIGKILL, zero failures, and the supervisor reaped.
- `make -j2 all`: PASS.
- `make -j2 test-portable`: PASS.
- `python3 scripts/check-bpf-command-custody.py`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `git diff --check`: PASS.

Evidence is retained at `zero-core/tests/results/cp060-pid-and-capacity-edges-20261220/final/`: compressed serial captures, input hashes and per-lane SHA-256 manifests.

## Qualification boundary

CP-060 proves the workload PID/start-time fence against reuse using the disposable guest's writable `ns_last_pid` control, and validates the defined 64-workload lifetime budget with an explicit 65th-fork denial. It does not prove every PID namespace, nested namespace or host PID allocator configuration.

ZH-015 remains PARTIAL. Still open: broader task exit/reap/task_free, TID/thread, nested PID namespace, clone3 and larger high-fan-in races; slot recycling; durable owner-death/restart/stale-generation recovery; host/provider anti-rollback; native x86 hardware/KVM; production KVM/Firecracker/jailer/attestation; physical power loss; and independent kernel/BPF/LSM review.

ZH-003 ADR-0001 remains PROPOSED. ZH-004 protected Mini Horizon runtime remains BLOCKED. ZH-008 canonical SSDB custody remains BLOCKED. ZH-009 Auth/AMF adapters and ZH-010 Terminal V4 pilot remain BLOCKED. ZH-011 release operations remain PLANNED; ZH-012 Arcum Horizon federation remains deferred.

No deployment, production data mutation, ordinary-host Zero arming or main/integration merge occurred.

History: `checkpoints/history/ZH-CP-060-2026-12-20.md`.
