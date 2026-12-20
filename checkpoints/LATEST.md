# Zero-Horizon Checkpoint — ZH-CP-064

Date: 2026-12-20
Active engineering branch: `work/cp064-owner-death-boundary`
CP-063 parent: `8f8954a9b441b9a3481560a9e591c2ca9e17199d`
CP-064 negative-qualification commit: `e208fcb69791ad61510d7d55ce7e72ce701d01ae`.

## Result — blocker reproduced

CP-064 adds a real owner-process exit boundary test. The broker/owner exits after ARM. The existing supervisor's attempt to fork after its fixed lease deadline is denied with EPERM, but both the already-running supervisor and its workload remain alive and report liveness after expiry. No surviving process runs the explicit two-pass reaper.

**Reproduced 3/3 fresh Oracle 7.0.0-1017 AArch64 QEMU TCG boots.** Evidence is stored under `zero-core/tests/results/cp064-owner-death-reaper-gap-20261220/final/`; `SHA256SUMS` verified.

This is a negative qualification: CP-064 confirms the lease currently denies new descendants but does not automatically tear down existing members after broker loss. ZH-015 remains PARTIAL; do not claim owner-death teardown or broker restart recovery is solved.

## Required next milestone

Design and implement an independently authorised Guardian/recovery process before ARM. It must survive broker exit; retain validated map and reaper-link custody; have a distinct exact process identity and narrowly scoped BPF command authority; trigger close/drain/revoke/kill after owner loss; recover partial publication and interrupted multi-pass teardown; and enforce durable generation/replay state across Guardian restart. Do not replace the current exact thread identity with a reusable PID or grant unrestricted root reaper access.

Other open gates remain: ADR-0001, protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF adapters, Terminal V4 pilot, release operations, Arcum Horizon federation, host/provider anti-rollback, physical power loss, native x86/KVM and production Firecracker/jailer/attestation, independent review, broader lifecycle and namespace tests.

No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.

History: `checkpoints/history/ZH-CP-064-2026-12-20.md`.
