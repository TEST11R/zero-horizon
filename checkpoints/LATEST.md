# Zero-Horizon Checkpoint — ZH-T074

Date: 2026-12-24
Repository: TEST11R/zero-horizon
Active engineering branch: `cursor/zh-finish-runtime-durability-ipc-d46f`
Base: PR #17 HEAD `12c0318372f143719d4f80053f4b78d527a7e695`
Engineering commit: `b2caceb595481f16615fd34539eac2f8d5024598`

**AI work, NOT RELEASE, ready for owner review/acceptance. Not independently reviewed by a human specialist.**

## Result

This checkpoint records the remaining in-repo Host OS runtime work on top of PR #17:

- Crash-safe local `DurableStore` with fsynced temp-rename, append/checkpoint log, monotonic revision/sequence, SHA-256 tamper checks, and an SSDB publisher-bound witness seam.
- Authenticated Unix-domain IPC server plus Rust and Python SDK clients, with tenant/app scoping on every call.
- Isolated unprivileged Work Module/provider subprocess execution through Zero Workload, including per-task working directories, health/readiness, drain, live upgrade and rollback.
- Local Ed25519 `AuthAuthority` embedding for signed enrollment, package verification, short-lived grants, revocation and policy-generation fencing.
- Dual-mode conformance: Host OS path passes; Zero-native path remains fail-closed with zero Host OS fallback.

Arcum Horizon remains separate. CP167 `0fba671` was not fabricated. Live Zero-native kernel `APP_SPAWN` execution is not claimed.

## Validation

- `cd components/mini-horizon && cargo fetch --locked && cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml && sh ci/check.sh`: PASS
- Zero Workload: 27 passed, 0 failed
- Mini Horizon V2: 185 passed, 1 ignored; 12 client-template tests; 8 SSDB restart-evidence verifier tests; 2 Python IPC tests
- Fresh generated Rust sample app: build/test/clippy PASS; live UDS handshake PASS
- Fresh generated Python sample app: compile/unittest PASS; live UDS handshake PASS
- `make -C zero-core -j2 all`: PASS
- `make -C zero-core -j2 test-portable`: PASS after installing `cpio`

Evidence ledger: `checkpoints/TRYOUTS.md` (ZH-T074).

## Remaining external gates

- CP167 unpushed source `0fba671` is still unavailable.
- Live Zero-native kernel binding is not integrated.
- Canonical SSDB GRID service custody, restart/restore and anti-rollback remain unqualified.
- Production host qualification, Terminal V4 pilot and release operations remain open.

No deployment, canonical SSDB mutation, ordinary-host Zero arming or main/integration merge occurred.
