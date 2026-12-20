# Zero-Horizon Checkpoint — ZH-CP-052

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: integration/mini-horizon-v2-import
CP-049 validated baseline: 9137c0012482972699bd72685fb7754e5249b3e9
Work branch: work/zh050-lock-witness-authority

CP-051 LOCK/session result:
- Broker sends the final authenticated GATED receipt and exits the encrypted receive loop; common teardown clears the channel and revokes the owner supervisor session generation.
- Same-channel protected PUT denial passed 3/3 fresh AArch64 QEMU TCG boots.
- QEMU guest retains the CP-047 test-only outer nested-KVM/Firecracker/jailer bypass; it is not native hardware isolation or host-root confidentiality.

CP-052 SSDB result:
- SSDB-GRID Batch 402 draft branch adds a publisher-bound append-only policy scoped by building + flat + table, enforced in local Desk and remote RegistryCustody before nonce spend.
- A distinct engine-held publisher principal/seed and epoch-scoped grant are provisioned outside the app connection; backup/restore reuses the principal and refreshes the grant.
- Batch-402 source is pinned separately in components/mini-horizon/ci/fixtures/ssdb-service-batch402.blobs (190 source files). Canonical ssdb-service-8cf908c.blobs and canonical check-ssdb-service.sh are unchanged.
- check-ssdb-service-batch402.sh /data/gpt-zero/ssdb-grid-appendonly --restart-only and --live both exited 0. Each source copy verified 190 files; the restart cases passed and the full 8-test V2 service smoke completed 6 passed / 2 intentionally ignored, including queued-witness publisher and restore/restart coverage.
- SSDB-GRID full Authority/Reception suites passed with Rust 1.89; strict Clippy, format and check also passed. Batch 402 review remains draft/unmerged (SSDB PR #1).

Open gates:
- ZH-008 remains BLOCKED: canonical installed SSDB service, real trusted V2 publisher integration, production UID/process isolation, external anti-rollback, managed restore and fresh authenticated V2 reconnect are not qualified.
- ZH-015 remains PARTIAL: dynamic kernel supervisor lease expiry/revocation and descendant teardown, remaining LOCK disconnect/flush/replay/concurrency tests, durable owner/replay lifecycle, host trust and independent kernel/BPF review remain open.
- ZH-004 remains BLOCKED; ADR-0001 remains PROPOSED. Terminal V4 pilot not started. Arcum Horizon federation remains optional and is not on the native-host critical path.

No deployment, production data mutation, service installation, ordinary-host Zero arming or main promotion occurred. See history/ZH-CP-051-2026-12-20.md and docs/CP-052-SSDB-BATCH-402-INTEGRATION.md.
