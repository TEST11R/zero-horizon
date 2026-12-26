# CP167 owner-channel integration boundary

Status: PARTIAL / NOT PRODUCTION-INTEGRATED (2026-12-26 IST)

## What currently works

- zero-workload validates Zero-native mode, generation, lease, task state and typed receipt shape.
- components/zero-workload/src/cp167.rs defines packed supervisor dispatch frames and the APP_SPAWN, APP_QUERY, APP_STOP line grammar.
- Cp167Harness is a local disposable test broker. The Rust wire tests and Mini Horizon action-to-CP167 tests pass against that harness.
- The separate zero-core C implementation implements measured-manifest dispatch and owner-mediated pidfd signalling. T077 has 3/3 fresh AArch64 QEMU TCG runs for that C broker/owner path.

## The production transport gap

Cp167UnixAuthority::transact currently opens a Unix stream, writes a plaintext APP_* line and reads a plaintext OK task/state line. This is the test protocol implemented by Cp167Harness.

The production zero-core broker does not accept that as an authenticated production channel. Its owner path performs the pinned Ed25519 broker/owner identity handshake, X25519 ephemeral agreement, HKDF/AEAD channel setup, an authenticated SESSION/UNLOCK exchange, and the owner-thread lease/receipt path. zero-core/src/owner.c wraps CP167 operations in those encrypted channel frames. A direct plaintext connection from Mini Horizon to the production broker is therefore incompatible and must fail closed.

## Required production adapter boundary

1. Keep owner Ed25519/X25519 private material and the protected volume key in the owner-controlled authority process. Never copy them into Mini Horizon, Terminal V4, the Work Module worker or an ordinary app.
2. Add a separate owner-side proxy/service that owns the authenticated broker session, performs the canonical handshake and lease lifecycle, and accepts only a narrow bounded local RPC from an authenticated local Zero Workload caller.
3. Authenticate local callers using peer credentials plus the Zero OS policy/LSM boundary; bind the caller/app identity, operation, policy generation, lease, request nonce and replay state. Reject paths, argv, shell text, arbitrary PIDs and raw privileged descriptors.
4. Return typed operation receipts bound to the broker identity/measurement, operation, task ID/state, policy generation, lease and request nonce. The local proxy must authenticate those receipts; a plain SHA-256 fingerprint is not a cryptographic signature or MAC.
5. On disconnect, stale measurement, failed handshake, revoked lease, generation mismatch, deadline expiry or malformed receipt: fail closed, revoke the owner lease, and never fall back to Host OS.
6. Exercise positive and negative paths in a disposable guest containing the real combined-LSM kernel, measured zcored, policy, production C broker/supervisor and the owner proxy. Keep this separate from the 21C zcored securityfs/APPREG control API until a verified adapter between those authorities is specified.

## Explicit non-claims

- Cp167UnixAuthority is not a production-secure adapter.
- Passing Cp167Harness tests does not prove live zcored or production broker connectivity.
- The C broker/owner T077 QEMU evidence and the T079 measured-21C boot evidence are separate until one guest run proves the exact integrated path.
- QEMU TCG is not native KVM, Firecracker/jailer, TPM anti-rollback or hardware attestation.
- No main merge or release is authorized by this note.
