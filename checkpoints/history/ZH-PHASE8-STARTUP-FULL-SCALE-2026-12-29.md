# ZH Phase 8 — startup-fixed canonical SSDB full-scale qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Verified on ERA ARM64 on 2026-12-29 at 18:29:27 UTC. This is the actual startup-fixed native engine test, separate from the earlier full-scale result on the pre-startup-fix engine and from the newer legacy-import/adoption candidates.

## Exact inputs

- Canonical SSDB source: `ab1925a85b49875a483ed7ce6bad7902a4dd3336` (tree `83416fef4ab36bbeab89fb8189ef4e14915a83ca`).
- Native ARM64 engine SHA-256: `bcd44602ba17585b8d8965798c130304b325c24643c60215cbe56c8a7260df85`.
- Operator binary: `a8a840f284b4c011ea94b4a4d97ed7d59532b05de9ffe2e0ae0c03445a10441e`.
- Independent Recorder binary: `c0304f0544b57e35282da540c715f4911994666ba5321bd3b5a32f721f0902c3`.
- Immutable test binary: `937a0fa89b2af9a5228a4634afcad130f8fe86a92d5c4f3853dae413a3f95f9f`.

## Actual result

- Synthetic payload: 20,635,145 bytes.
- 429 closed steps, 11 native independently witnessed migrations.
- Exact actual native CLI manifest/readback verified.
- Test time: 7,278.96 s; 1 passed, 0 failed, 30 filtered.
- `NATIVE_SEGMENTED_ROLLOVER_SCALE_PASS payload_bytes=20635145 steps=429 migrations=11 exact actual CLI verify`
- `TEST_EXIT=0 DISK_GUARD=0 CLOSED=1`; exact test fixture independently confirmed absent.
- Root and data usage remained below the configured guard. No live state was copied into the fixture or changed.

The three logs were copied to durable owner-private ERA evidence `/data/zeromium-build/evidence/phase8-startup-full-scale-20261229-1829` and independently checksum-verified:

| Evidence | SHA-256 |
|---|---|
| scale-full-v2.log | 49371ef381165a45f7f211d03bbad2673ed913186d5b89a3f83190d526116f09 |
| scale-full-v2-monitor.log | 583821321297143a31c5ba86b6bca98e3ee9114555afdff31df20b00159e587c |
| scale-full-v2.status | 832483352c174b61445d50cd19f311b5c64f73936083e9f24ad4d96f9a0fe796 |
| SHA256SUMS index | ee0100ea7976db48b699e8e4f639b2a0fa55db18a0063c15e276ce332e184252 |

## Scope and remaining gates

This qualifies the exact startup-fixed engine's isolated full-size recovery fixture, not the live legacy source, any newer engine, actual Vault provider execution, or release activation. The independently signed exact live replica, canonical witnessed legacy route adoption/registration, fresh rollback backup, and new lab candidate signature remain required. The current live 39443/39444/39445 checks all returned HTTP 200, including signed-in User Bridge and Admin; original service PIDs were unchanged. Production ANP remains closed and R2D2 remains out of scope.
