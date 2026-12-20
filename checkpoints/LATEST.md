# Zero-Horizon Checkpoint — ZH-CP-060

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Active engineering branch: `work/cp060-pid-reuse`
CP-059: `c7991654855f60eee31ae0b9f2b775959edc06bc`
CP-060 engineering commit: `17ba1c64e8ca5e5b18957770f045d78cd4a6c756`
CP-060 checkpoint metadata commit: pending at checkpoint write.

## Result

CP-060 adds two negative controls for the CP-059 fixed 128-slot protected-group inventory. It does not change the production BPF/reaper implementation.

### PID reuse

A protected workload exits and is wait-reaped. The test rewinds the disposable guest's `/proc/sys/kernel/ns_last_pid` and creates a new untracked owner child with the exact numeric PID of the retired workload. The foreign process remains alive and responds to pipe heartbeats.

At lease expiry, the bounded reaper resolves the reused PID but rejects the stale inventory entry because `task_struct.start_time` differs. Only the original supervisor is signaled: 258 iterator callbacks, one matched, one accepted SIGKILL, zero failures. The foreign process answers after the reaper and is then stopped/reaped by the owner.

### 64-slot capacity

The supervisor publishes 64 workload admissions, then wait-reaps all 64 children. Admission 65 is denied with `EPERM`. After expiry, the 128-slot inventory is fully traversed (258 callbacks); 64 stale workload records are skipped and only the supervisor is signaled/reaped.

## Validation

Oracle `7.0.0-1017-oracle` AArch64 QEMU TCG:

- PID-reuse foreign-process negative control: 3/3 fresh boots.
- 64-slot capacity / 65th admission denial: 3/3.
- Combined CP-060 edge matrix: **6/6 guest boots passed**, all exits 0.
- `make -j2 all`: PASS.
- `make -j2 test-portable`: PASS.
- `python3 scripts/check-bpf-command-custody.py`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `git diff --check`: PASS.
- Both evidence lanes have compressed serial logs and verified SHA-256 manifests.

Evidence: `zero-core/tests/results/cp060-pid-and-capacity-edges-20261220/final/`.

## Remaining qualification

ZH-015 remains PARTIAL. The PID-reuse test uses the disposable guest's writable `ns_last_pid` control and does not qualify every PID namespace or host allocator. Broader task exit/reap/task_free, TID/thread, nested PID namespace, clone3 and high-fan-in cases remain open. Workload slots are not recycled within a group generation; the group remains limited to 64 lifetime workload admissions plus 64 supervisor entries.

Durable owner-death/restart/stale-generation recovery, host/provider anti-rollback, fixed-TTL/no-renewal acceptance, native x86 hardware/KVM, production KVM/Firecracker/jailer/attestation, physical power loss and independent kernel/BPF/LSM review remain open.

ZH-003 ADR-0001 remains PROPOSED. ZH-004 protected Mini Horizon runtime remains BLOCKED. ZH-008 canonical SSDB custody remains BLOCKED. ZH-009 Auth/AMF adapters and ZH-010 Terminal V4 pilot remain BLOCKED. ZH-011 release operations remain PLANNED; ZH-012 Arcum Horizon federation remains deferred.

No deployment, canonical SSDB mutation, ordinary-host Zero arming or main/integration merge occurred.

History: `checkpoints/history/ZH-CP-060-2026-12-20.md`.
