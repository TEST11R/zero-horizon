# Zero-Horizon Checkpoint — ZH-CP-061

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Active engineering branch: `work/cp061-multi-supervisor`
CP-060: `17ba1c64e8ca5e5b18957770f045d78cd4a6c756`
CP-061 engineering commit: `854c279e821261e700704b1bd6abd61cac577fd8`
CP-061 checkpoint metadata commit: `e046d777d9cfe279ad0bbb6e8a93afc6b7d45f92`

## Result

CP-061 validates two distinct supervisors in one protected group. Each supervisor is enrolled through its own pidfd, authorized at the same group generation and lease deadline, and stored in its own upper-half inventory slot. Each publishes one workload into the lower-half inventory.

At expiry, the bounded reaper closes admission, revokes both supervisors, validates both supervisors and both workloads through TASK_STORAGE, signals all four protected processes and the owner wait-reaps all four.

## Validation

Oracle 7.0.0-1017 AArch64 QEMU TCG:

- Two-supervisor enrollment, workload publication and expiry: 3/3 fresh boots.
- Every run reports 258 iterator callbacks, two supervisor revocations, four matching protected members, four accepted SIGKILLs, zero failures and guest exit 0.
- Both supervisors and both workloads are wait-reaped.
- make -j2 all: PASS.
- make -j2 test-portable: PASS.
- BPF source-custody checker: PASS.
- Runner shell syntax: PASS.
- Evidence logs and SHA-256 manifest: verified.

Evidence: `zero-core/tests/results/cp061-multi-supervisor-20261220/final/`.

## Qualification boundary

CP-061 verifies two distinct supervisor inventory slots, not all 64. Full supervisor slot exhaustion/capacity, partial enrollment/inventory publication rollback, owner death during multi-supervisor teardown, broker restart and durable generation/replay recovery remain open. PID namespace/thread/TID/clone3 and broader task-exit/task_free race families remain open.

ZH-015 remains PARTIAL. Fixed-TTL/no-renewal acceptance, host/provider anti-rollback, native x86 hardware/KVM, production KVM/Firecracker/jailer/attestation, physical power loss and independent kernel/BPF/LSM review remain open.

ZH-003 ADR-0001 remains PROPOSED. ZH-004 protected Mini Horizon runtime remains BLOCKED. ZH-008 canonical SSDB custody remains BLOCKED. ZH-009 Auth/AMF adapters and ZH-010 Terminal V4 pilot remain BLOCKED. ZH-011 release operations remain PLANNED; ZH-012 Arcum Horizon federation remains deferred.

No deployment, canonical SSDB mutation, ordinary-host Zero arming or main/integration merge occurred.

History: `checkpoints/history/ZH-CP-061-2026-12-20.md`.
