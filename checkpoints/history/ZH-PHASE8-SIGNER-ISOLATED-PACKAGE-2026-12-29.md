# Phase 8 signer-isolated native Terminal package — 2026-12-29

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Scope and exact source

Codex removed unnecessary Vault signer loading from ordinary Terminal recovery while retaining validation of all five mount and integrity pins. Four ordinary sessions are selected; no generic critical Vault release or serving authority is added. The exact tested Codex source was `1e00dc0917fc7063fa2fff7c4296d5e61acb4c2f`. The integrated build source is `eb45476f5156150d700c7b204bfa346eb2eaccd1`, tree `9eccb1b53f4d83968c58a8b4d87826c18754d9e3`, preserved in the merge's parent history. This source includes the exact selected-candidate/backup preflight and labels historical OS dependency inspection separately. The other merge parent `e9deef3641aaff29038e3c1c65a147ca3fc9590c` adds only prior-engine full-scale evidence.

## Actual build and tests

Native ARM64 build-only installer completed with exact canonical startup-fixed engine source ab1925a, pinned historical client a1bad442, locked/offline compilation. No production services or package replaced. Codex passed 18 tests across its three runs: 12 native units, one actual missing Vault signer regression, three actual engine-only recovery/migration/replica tests (14.80s), and the two actual staged host-specific SIGKILL/replica tests (12.84s). Native library strict Clippy, formatting and optimized build passed. The full host was compiled and verified by the normal build-only staging recipe. All checksum and Python startup-profile, rollback and selected-vs-historical preflight tests passed. Exact newly built AMF recovered normal Unix runtime passed in 69.24s, exact staged measured worker test passed in 0.02s, and exact new operator rotation passed in 394.87s (old instance closed, actual new durable journal mutation, old scope refused). No network expansion or credential release was tested or authorized.

## Custody

Stable unsigned candidate: `/data/zeromium-build/candidates/phase8-cpu-signer-eb45476-unsigned-package`. Verified 16 SHA256SUMS members and exactly 17 regular files including the manifest; neither signature nor executability on the package members. Both sentinelx and zbuild independently verified all checksums and read/write access; no locking or old-package replacement.

| Evidence | SHA-256 |
|---|---|
| Manifest | `16e4ef47c6a4c08c766dd7eef00eb890a702cb65387e648bf9870b3d3b2f32dd` |
| Receipt | `98bd284054235eb533d856f6eddaadd95918321202f65372c6cd8e8e4d3304bf` |
| Stage log | `24902b6261dd6d3ccabcaf4f232198d8746e73a92e03a82089146d50103176d1` |
| Prepare log | `1b50dc3274b89dff89b3fc775e382fc3beac8316e3fca0930dc58a34acc52e55` |
| Host binary | `7f780ba4d366d10e371379ec218629d00475748391eb6789b0df4997a68b38c1` |
| Engine binary | `bcd44602ba17585b8d8965798c130304b325c24643c60215cbe56c8a7260df85` |
| Terminal worker | `7332a687735d098adc94de61ccc6b1bac2aad00f1892ccf65c4356f5364f0ca1` |
| AMF runtime | `dfaed91e4a3cc48a55843db11454269865e86929a2726892c20352d03f98572b` |
| Module worker | `b95d04bc0f50aa7e66f90f1ebf3875699628c3dd23c7670ea8cd27b140f2d628` |
| Operator | `a8a840f284b4c011ea94b4a4d97ed7d59532b05de9ffe2e0ae0c03445a10441e` |
| Codex engine test log | `99065f7805ce00240d35b13058ca35c37e2b8233f160492dd8d8dc66f97dbb4d` |
| Codex actual host test log | `a16f6ebe6a87f8efbf03e10931808b11f14feede04410f0a70d85c8a32d973c4` |
| Actual AMF log | `f3fae7a5f14582c80ffd4f3d9a16b1202a3fa5d9c5fa122486a5111e32a709b8` |
| Actual worker log | `6aa91e3e0afc4fdca691529426f8ae2781bb91c46ade5565d789fbfe80b0d3fb` |
| Actual rotation log | `d2e77d5fe89b81d14ac1d842fcd260338f56d4ecb0c8a842b21e0bf024797671` |

Root evidence retained in `/var/tmp/zh-phase8-signer-stage.0fbRjTEG/`; Codex-specific hashes are from its actual tool evidence, disposable copies removed. New engine/operator small migration (65,555 bytes, 3 steps, 1 witnessed migration, real CLI verification) passed 67.77s, full-size exact new pair test remains underway. Previous 20,635,145-byte 429-step/11-migration result pertains to older engine bytes as recorded separately. Critical Vault independently enrolled true human quorum, operation claim/reseal and RECORDER closure, consistent live native origin backup, independently signed lab artifact and activation remain gated. Production ANP remains closed; R2D2 excluded. No live deployment.
