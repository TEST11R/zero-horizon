# Zero-Horizon Checkpoint — ZH-CP-061

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Active engineering branch: `work/cp061-multi-supervisor`
CP-060: `17ba1c64e8ca5e5b18957770f045d78cd4a6c756`
CP-061 engineering commit: pending at checkpoint write.

## Result

CP-061 adds a disposable guest integration test for two distinct supervisors in one protected group. Each is enrolled through its own pidfd, authorized for the same group generation and lease deadline, and occupies its own upper-half inventory slot. Each supervisor then publishes one workload into the lower-half inventory.

At expiry, the bounded reaper closes admission, revokes both supervisors, validates both supervisors and both workloads through TASK_STORAGE, and signals all four protected processes. The owner wait-reaps both supervisors and both adopted workloads.

## Validation

Oracle `7.0.0-1017-oracle` AArch64 QEMU TCG:

- Two-supervisor enrollment, workload publication and expiry: **3/3 fresh boots**.
- Each run reports two supervisors revoked, six TASK_STORAGE records validated, four matching protected members, four accepted SIGKILLs, zero failures and 258 iterator callbacks across the two map-element passes.
- Both supervisors and both workloads are wait-reaped.
- `make -j2 all`: PASS.
- `make -j2 test-portable`: PASS.
- `python3 scripts/check-bpf-command-custody.py`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `git diff --check`: PASS.

Evidence: `zero-core/tests/results/cp061-multi-supervisor-20261220/final/` with three compressed serial captures, input hashes and SHA-256 manifests.

## Qualification boundary

CP-061 verifies two distinct supervisor inventory slots, not all 64. Full supervisor slot exhaustion/capacity, partial enrollment/inventory publication rollback, owner death during multi-supervisor teardown, broker restart and durable generation/replay recovery remain open. PID namespace/thread/TID/clone3 and broader task-exit/task_free race families also remain open. The workload capacity remains 64 lifetime admissions; workload slots are not recycled within a group generation.

ZH-015 remains PARTIAL. Fixed-TTL/no-renewal acceptance, host/provider anti-rollback, native x86 hardware/KVM, production KVM/Firecracker/jailer/attestation, physical power loss and independent kernel/BPF/LSM review remain open. ZH-003 ADR-0001 remains PROPOSED; ZH-004 protected Mini Horizon runtime, ZH-008 canonical SSDB custody, ZH-009 Auth/AMF and ZH-010 Terminal V4 remain BLOCKED; ZH-011 remains PLANNED and ZH-012 deferred.

No deployment, canonical SSDB mutation, ordinary-host Zero arming or main/integration merge occurred.

History: `checkpoints/history/ZH-CP-061-2026-12-20.md`.
