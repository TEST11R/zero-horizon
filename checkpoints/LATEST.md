# Zero-Horizon Checkpoint — ZH-CP-062

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Active engineering branch: `work/cp062-supervisor-capacity`
CP-061 engineering commit: `854c279e821261e700704b1bd6abd61cac577fd8`
CP-062 engineering commit: cb0ee9da0338c647825d15f23120df82b729aac8.

## Result

CP-062 qualifies the full 64-entry supervisor half of the fixed 128-slot inventory. The owner enrolled 64 distinct supervisors through separate pidfds, authorized each for the same group generation and absolute deadline, and armed only after all 64 supervisor TASK_STORAGE/inventory records were present.

A 65th supervisor candidate was rejected at enrollment with E2BIG and was killed/reaped by the owner. At expiry the bounded reaper traversed both map-element passes (258 callbacks total), revoked all 64 supervisor records, validated 64 protected tasks in each pass, accepted 64 SIGKILLs with zero failures, and the owner wait-reaped all 64 supervisors.

## Validation

Oracle 7.0.0-1017 AArch64 QEMU TCG:

- Full supervisor capacity / supervisor 65 rejection: 3/3 fresh boots.
- Each run: 258 iterator callbacks, 128 TASK_STORAGE validations across both passes, 64 supervisor revocations, 64 matches, 64 accepted SIGKILLs, zero failures.
- All 64 supervisors wait-reaped; guest exits 0.
- make -j2 all: PASS.
- make -j2 test-portable: PASS.
- BPF source-custody checker: PASS.
- Runner shell syntax: PASS.
- git diff --check: PASS.
- Serial evidence and per-lane SHA-256 manifest: verified.

Evidence: `zero-core/tests/results/cp062-supervisor-capacity-20261220/final/supervisor-capacity-64/`, with input hashes at `final/input-sha256.txt`.

## Remaining qualification

ZH-015 remains PARTIAL. CP-062 qualifies all 64 supervisor slots for the current owner/group lifecycle, but not partial supervisor TASK_STORAGE/inventory publication failure, owner death during enrollment or reaping, broker restart, stale-generation/replay recovery, slot reuse or multi-generation rollover. Broader task exit/reap/task_free, PID/TID, namespace/thread/clone3 and high-fan-in cases also remain open.

Fixed-TTL/no-renewal acceptance, host/provider anti-rollback, native x86 hardware/KVM, production KVM/Firecracker/jailer/attestation, physical power loss and independent kernel/BPF/LSM review remain open. ZH-003 ADR-0001 remains PROPOSED; ZH-004 protected Mini Horizon runtime, ZH-008 canonical SSDB custody, ZH-009 Auth/AMF and ZH-010 Terminal V4 remain BLOCKED; ZH-011 remains PLANNED; ZH-012 is deferred.

No deployment, production data mutation, ordinary-host Zero arming or main/integration merge occurred.

History: `checkpoints/history/ZH-CP-062-2026-12-20.md`.
