# Zero-Horizon Checkpoint — ZH-T075

Date: 2026-12-24
Repository: TEST11R/zero-horizon
Active engineering branch: `cursor/zh-cp167-zero-native-dispatch-2e8b`
Base: PR #18 HEAD `cf5131687a33544b5b07bb35440c398f64a1646b`
CP167 import: `origin/grok/cp167-source-import-20261224` HEAD `c579f0b8a1842f7c38dbdefb58b0436822920194`
Era source identity: `0fba671e14747031b436fa2363e62b7634a305f7`
Engineering commit: `18f7ee7d4ce3bfa990d3de055164a27dfa1d90a4`

**AI work, NOT RELEASE, ready for owner review/acceptance. Not independently reviewed by a human specialist.**

## Result

This checkpoint reconciles CP161–CP167 text source into `zero-core/` and `integration/zero-process-lifecycle/`, then wires Zero Workload Slice C to the CP167 `APP_SPAWN` / `APP_QUERY` / `APP_STOP` Unix protocol.

- CP167 dispatcher, admission owner, kernel admission RPC and related CP160-era build files required to compile that dispatcher are present.
- Executable bits were restored on `zero-core/scripts/run-measured-exec-guest.sh` and `zero-core/scripts/run-broker-owner-manifest-e2e-guest.sh`.
- The static BPF custody check was aligned with the CP167 broker handshake, dedicated supervisor fork and multiline receive path.
- Zero Workload `ZeroNative` talks CP167 broker commands and packed `supervisor_dispatch.h` frames. Missing broker, invalid receipt, expired lease and revoked generation fail closed with no Host OS fallback.
- Mini Horizon V2 Action → Work Module → grant re-check → Zero Workload `ZeroNative` succeeds against a local CP167 harness and denies when the broker is absent or the grant is revoked.

The 16 binary `.gz` historical QEMU serial logs were omitted from the text-only GitHub export and remain intact on `era`. Arcum Horizon remains separate. Auth remains an embedding boundary.

## Validation

Local Linux host, not a live Zero OS QEMU boot:

- `make -C zero-core -j2 all`: PASS
- `make -C zero-core -j2 test-portable`: PASS
- `make -C zero-core test-supervisor-dispatch-protocol test-supervisor-lease-handshake`: PASS
- `make -C integration/zero-process-lifecycle test CC=gcc`: PASS (`cc`/clang rejects the GNU fsverity flexible-array extension under `-Werror`)
- `cd components/mini-horizon && cargo fetch --locked && cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml && sh ci/check.sh`: PASS
- Zero Workload: 32 passed, 0 failed
- Mini Horizon V2: 188 passed, 1 ignored; 12 client-template tests; 8 SSDB restart-evidence verifier tests; 2 Python IPC tests

## Remaining external gates

- Live Zero OS QEMU/hardware boot qualification on the 21C OS image.
- Re-attachment or independent review of the 16 omitted `.gz` serial logs from `era`.
- Canonical SSDB GRID service custody, restart/restore and anti-rollback.
- Production host qualification, Terminal V4 pilot and release operations.

No deployment, canonical SSDB mutation, ordinary-host Zero arming or main/integration merge occurred.
