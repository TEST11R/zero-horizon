# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**Last reviewed:** 2026-12-20 (CP-064 owner-death reaper gap reproduced)

This is the top-level milestone tracker for the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Project boundary

- **Arcum Zero** remains the parent protected-execution and security platform.
- **Mini Horizon V2** is the embedded local application/capability runtime. It does not become the security authority.
- **Arcum Horizon** is a separate standalone project/repository. It is not being imported into this workspace. Any future connection is optional and separately gated.
- **SSDB GRID, Auth, AMF and ANP** remain independent dependencies with their own contracts and qualification requirements.

## Status vocabulary

- **PLANNED:** defined, not started.
- **IN PROGRESS:** implementation or review actively underway.
- **PARTIAL:** some code/evidence exists, but exit criteria are incomplete.
- **VALIDATED:** all stated exit criteria for this milestone passed in the recorded environment. This does not imply production acceptance.
- **BLOCKED:** cannot safely proceed until a named dependency or qualification is available.
- **DEFERRED:** intentionally not part of the current delivery slice.

A milestone may be closed only with a checkpoint that records commit SHA, source revision, exact commands, results, negative/denial evidence, limitations and reviewer decision. Documentation or a passing unit test alone cannot close a live integration or security gate.

## Milestone register

| ID | Milestone | Current state | Exit evidence |
|---|---|---|---|
| ZH-000 | Unified workspace and Mini Horizon source baseline | **VALIDATED — workspace baseline only** | New workspace exists; Mini Horizon subtree import/history preserved; clean integration branch; component map checks and full local Mini Horizon check suite pass. This is not Zero Core integration. |
| ZH-001 | Arcum Zero source synchronization and architecture inventory | **PARTIAL — source integrated; ongoing upstream/source audit and architecture approval remain** | Zero Core is present and builds/tests on the merged workspace. The old 383-file snapshot is historical; verify future upstream changes and maintain a reviewed current source inventory. |
| ZH-002 | Provenance-preserving Zero Core integration into this workspace | **VALIDATED — initial import/provenance only** | Zero Core source and history are integrated; CP-046 records original CP-032 feature tips as ancestry without overwriting evolved code. Current Zero Core build/portable suite and x86-64 cross-compile pass. This does not mean Zero is production-qualified or continuously synchronized with upstream. |
| ZH-003 | Zero ↔ Mini Horizon authority boundary and ADR | **PARTIAL — ADR-0001 remains PROPOSED** | ADR-0001 keeps the cryptographic broker separate from Mini Horizon and makes Zero the final security authority. It still requires architecture/security review and an accepted process, identity, transport and failure model before production runtime code. |
| ZH-004 | Real embedded runtime composition | **BLOCKED — protected runtime composition not implemented** | No production Zero-managed Mini Horizon process/sidecar, authenticated typed IPC, complete protected process group or fail-closed launch lifecycle exists. Blocked on accepted ADR-0001 and ZH-015 kernel admission/revocation. |
| ZH-005 | V2-owned application template integrated with Zero | **PARTIAL — Rust/Python starter and generator exist** | V2 owns the Rust/Python Client App Template, generator, stable app-ID handling and pre-auth config. Exit requires a real Zero-managed runtime, trusted app enrollment, external transport and end-to-end app registration/binding. |
| ZH-006 | App-facing SDK/adapter and typed capability invocation | **PARTIAL — in-process Rust API and narrow fixtures** | LocalClient, app-scoped bindings, native task APIs and checked-add/read fixtures exist. General cross-process typed invocation, Python transport, authenticated IPC, task/result/cancel protocol and production authority context remain open. |
| ZH-007 | Provider package lifecycle and isolated activation | **PARTIAL — package/health fences and disposable isolation probes** | Signature/package validation, quarantine/staging, health-channel custody and generation fencing exist; Bubblewrap/isolated-peer probes passed on disposable local Linux. Production supervised activation, exact package-to-child identity, process custody, full drain/upgrade/rollback/revocation and designated-host qualification remain open. |
| ZH-008 | Canonical SSDB GRID persistence and recovery | **BLOCKED — canonical installed-service and production witness custody not qualified** | Build 006Z proved the ordinary fixture grant can rewrite the witness. SSDB-GRID Batch 402 now has a draft publisher-bound append-only Registry policy and engine-held per-epoch publisher; its full Authority/Reception suites and the experimental Mini Horizon V2 live service smoke pass (6 passed, 2 ignored) on a separate 190-file review pin. The canonical 8cf908c pin remains unchanged and SSDB PR #1 is draft/unmerged. Still open: trusted V2 custodian integration, production UID/process isolation, managed service restart/restore, host/provider-resistant anti-rollback and fresh authenticated reconnect. |
| ZH-009 | Canonical Auth and AMF authority adapters | **BLOCKED — canonical adapters not integrated** | V2 has scoped in-process proof/binding fixtures, not production Auth/AMF trust. Need reviewed identity/signing custody, installed app/publisher enrollment, exact app/tenant/member/device/operation grants, revocation and fail-closed destination checks. |
| ZH-010 | Terminal V4 first real application pilot | **BLOCKED — no live pilot** | Pinned Terminal source and signed-read fixtures are not production enrollment. Requires stable app ID, installed OAuth registration, verified publisher, signed release/manifest/deployment, Ship/device FileRead grant, qualified provider/SSDB, approved cross-host route and one independently closed harmless read. |
| ZH-011 | Release, install, recovery and operations | **PLANNED — release acceptance not started** | Requires signed/version-pinned artifacts, managed install/update/rollback, off-host backup/restore, service restart, observability, runbooks, operator approval and designated-host production verification. |
| ZH-012 | Optional Arcum Horizon remote-workforce adapter | **DEFERRED / EXTERNAL GATE** | Arcum Horizon remains separate. The remote workforce adapter is optional for the first native-host pilot and waits for Horizon H07 plus Auth/AMF/ANP/host qualification. Native Mini Horizon execution must work without Horizon. |
| ZH-013 | Architecture target matrix and AArch64/x86-64 guest qualification | **PARTIAL — AArch64 and x86-64 QEMU TCG guest evidence exists** | AArch64 and x86-64 QEMU TCG guest matrices pass; x86-64 cross-compile passes. Still open: native x86 hardware/KVM host, broad distro/kernel/libc/compiler/filesystem/namespace matrix, physical host behavior and independent kernel/BPF review. |
| ZH-014 | Zero protected-process lifecycle prototype | **PARTIAL — manager-owned launcher prototype only** | Shared-gate launcher, opened-ELF exec, pidfd identity/reaping, descriptor hygiene and 12-scenario native/sanitizer/analyzer evidence exist. Callbacks remain test stubs, it is not wired to the production kernel admission API, and no protected Mini Horizon process has been launched. |
| ZH-015 | Kernel-backed protected-process group admission | **PARTIAL — atomic admission close/drain, held-fork and failed-fork qualification, bounded 128-slot reaper, PID-reuse rejection, 64-workload and 64-supervisor capacity boundaries, and two-supervisor teardown pass in disposable AArch64 QEMU; broader lifecycle and production security qualification remain open** | Production BPF command mediation, BTF TASK_STORAGE admission, shared 64-token spawn budget, signed broker/owner lease, fs-verity manifest and local recovery journal exist. CP-051 same-channel post-LOCK denial passed 3/3 AArch64 QEMU TCG boots. CP-053 adds signed fixed 24-hour supervisor TTL, BPF deny-new-task at expiry, inherited child deadline and absolute-deadline broker frame receive. CP-054 proves known-PID teardown. CP-055 adds two-pass referenced-task teardown. CP-056 adds atomic CLOSED/in-flight admission reservation and fail-closed drain. CP-057 adds sequential lifecycle churn. CP-058 proves a successful fork held across revocation plus injected failed-fork pending-key rollback, each 3/3. CP-059 replaces the full-system task scan with two map-element iterator passes over a fixed 128-slot array (64 workload admissions plus 64 supervisor entries), with exact PID/start-time and TASK_STORAGE group/generation/policy/slot/role/lifecycle validation; its five-lane matrix passes 15/15. CP-060 proves PID-reuse rejection and 64-workload admission/65th denial, 3/3 each. CP-061 verifies two distinct supervisor slots and teardown of two supervisors plus their workloads (3/3). CP-062 enrolls all 64 supervisor slots, rejects supervisor 65 with E2BIG, authorizes all 64 and reaps all 64 on expiry (3/3); each run reports 258 iterator callbacks, 64 matches/signals, zero failures and all 64 wait-reaped. CP-063 adds transactional supervisor publication: TASK_STORAGE-first ordering, inventory-write rollback, rollback-failure fail-closed behavior, retry repair and idempotent slot accounting, verified 3/3 QEMU boots. CP-064 negatively qualifies owner death after ARM: the fixed lease still denies a supervisor's new fork after expiry, but existing supervisor/workload members remain alive because no independently authorised reaper survives broker exit; reproduced 3/3 QEMU boots. Still open: pre-authorised Guardian and owner-loss teardown, owner death during partial enrollment/reaping, broker/Guardian restart and stale-generation recovery, supervisor slot reuse/multi-generation rollover; broader task-free/exit/reap, TID/thread, nested PID namespace, clone3 and high-fan-in; fixed signed TTL has no in-place renewal; host/provider anti-rollback; physical power-loss; production KVM/Firecracker/jailer and attestation; native x86 host and independent kernel/BPF review. |

## CP-050–CP-064 focused engineering batch

The focused work is recorded in CP-050 LOCK and SSDB witness custody acceptance on work/zh050-lock-witness-authority. CP-051 implemented the LOCK/session close boundary and passed same-channel post-LOCK denial on 3/3 AArch64 QEMU TCG boots. CP-052 integrated the draft SSDB Batch 402 publisher-bound witness policy into a separate Mini Horizon test pin and passed disposable live service-recovery tests; canonical SSDB remains unchanged and ZH-008 is BLOCKED. CP-053 adds signed fixed supervisor TTL, kernel deny-new-task and absolute broker frame receive. CP-054 proves known-PID teardown. CP-055 adds two-pass automatic task discovery, supervisor lifecycle revocation and referenced-task SIGKILL delivery. CP-056 adds atomic admission close/count and fail-closed drain. CP-057 adds sequential lifecycle churn. CP-058 proves held-fork/revoke and injected failed-fork rollback/task_free idempotence (3/3 each). CP-059 introduces the bounded 128-slot PID/start-time inventory and two map-element iterator passes (15/15 QEMU boots across init, arm, expiry, held-fork and rollback). CP-060 proves PID-reuse rejection and the 64-workload/65th-denial capacity edge (6/6 combined boots). CP-061 proves two separately enrolled supervisors occupy distinct inventory slots, each publishes a workload, and all four processes are signaled/reaped by the bounded reaper (3/3). CP-062 verifies all 64 supervisor slots are enrolled and authorized, supervisor 65 is rejected with E2BIG, and expiry revokes/signals/reaps all 64 (3/3); each run records 258 iterator callbacks, 64 matches/signals and zero failures. CP-063 moves supervisor publication to TASK_STORAGE-first order, rolls back inventory-write failures, blocks ARM on rollback failure, and verifies same-process repair/idempotency plus lease-expiry teardown (3/3). CP-064 proves that broker exit after ARM leaves existing group members alive past lease expiry even though a new supervisor fork is denied (3/3); no independent reaper runs. Evidence is under zero-core/tests/results/cp064-owner-death-reaper-gap-20261220/final/. ZH-015 remains PARTIAL and owner-death teardown is a release blocker: a pre-authorised Guardian, owner-loss trigger, partial-reaper recovery and broker/Guardian restart anti-replay are not implemented. Broader exit/reap, TID/thread, namespaces, clone3, durable recovery, host/provider anti-rollback, native hardware and independent review also remain open. See docs/CP-052-SSDB-BATCH-402-INTEGRATION.md, docs/CP-053-SUPERVISOR-LEASE-EXPIRY.md, docs/CP-054-OWNER-DESCENDANT-TEARDOWN.md, docs/CP-055-AUTOMATIC-GROUP-TEARDOWN.md, docs/CP-056-ATOMIC-TASK-ADMISSION-DRAIN.md, docs/CP-058-HELD-FORK-AND-FAN-IN-QUALIFICATION.md, docs/CP-059-BOUNDED-GROUP-INVENTORY.md, docs/CP-060-PID-REUSE-AND-CAPACITY-QUALIFICATION.md and docs/CP-061-MULTI-SUPERVISOR-INVENTORY.md, docs/CP-063-SUPERVISOR-PUBLICATION-ROLLBACK.md and docs/CP-064-OWNER-DEATH-REAPER-GAP.md.

## Dependency order — refreshed at CP-064

1. Reconcile the threat model and accept/revise ADR-0001; complete the remaining LOCK-before/after-receipt, disconnect, flush, replay, repeated reconnect and queued-command race tests.
2. ZH-015: CP-055 implements automatic discovery, CP-056 adds atomic admission close/drain, CP-057 adds sequential churn, CP-058 proves held-fork and failed-fork rollback, CP-059 adds the bounded 128-slot PID/start-time inventory, CP-060 verifies PID reuse and 64-workload capacity, CP-061 validates two supervisor slots, CP-062 fills all 64 supervisor slots while rejecting supervisor 65 with E2BIG, CP-063 qualifies transactional supervisor publication rollback/retry, and CP-064 reproduces the missing independent reaper after broker exit. Still required: design and implement a separately authorised Guardian before ARM; owner-loss-triggered close/drain/two-pass teardown; partial publication/reaper interruption recovery; broker/Guardian restart and stale-generation anti-replay; supervisor slot reuse/multi-generation rollover, broader task exit/reap, TID/thread, nested PID namespace, clone3 and high-fan-in lifecycle; host/provider anti-rollback; native hardware/runtime qualification; and independent kernel/BPF review.
3. Durable owner/replay lifecycle, trusted anti-rollback, physical crash/power-loss evidence and normal production outer-runtime/attestation qualification.
4. ZH-004: Zero-managed Mini Horizon process group and typed authenticated IPC, only after the kernel authority and ADR gates pass.
5. V2: production provider lifecycle/isolation, general Rust/Python typed SDK transport, canonical Auth/AMF and canonical SSDB witness/service/restart recovery.
6. ZH-010: actual Terminal V4 application enrollment/grant, provider/storage qualification, cross-host read and independent closure.
7. ZH-011: signed release, install/update/rollback, off-host restore, observability and operations.
8. ZH-012: optional Arcum Horizon/ANP workforce adapter after external H07 and its own trust gates.

ZH-013 is a cross-cutting architecture qualification gate before production multi-architecture claims. ZH-014 is a useful non-production prototype, not a substitute for ZH-015. Local-first native execution does not depend on Arcum Horizon.

Parallel work is allowed only when it does not bypass a dependency or cause two builders to edit the same files.

## Checkpoint rules

Every work session must:

1. Read this register and `checkpoints/LATEST.md`.
2. Fetch the current branch and inspect `git status`, HEAD and recent commits before editing.
3. Select one milestone and state its measurable acceptance criteria.
4. Record every actual test/tryout in `checkpoints/TRYOUTS.md`.
5. Update `checkpoints/LATEST.md` after a meaningful change or blocked attempt.
6. Update this register only when evidence supports a status change.
7. Commit a focused change and verify the remote branch/commit. Never force-push or overwrite concurrent work.
8. Record open risks and the exact next acceptance criteria.

The latest checkpoint is the handoff authority for current workspace state. Historical checkpoint entries remain immutable; append a new checkpoint instead of silently rewriting past evidence.

## Builder coordination

Dots and the ChatGPT builder use GitHub as the shared coordination boundary; their local disks are not assumed to be shared. Before work, each must synchronize. Assign one owner per file/feature slice or coordinate explicitly. Small focused commits are preferred. Do not merge to `main`, deploy, install services, change SSH access, arm Zero, or modify production data without explicit approval.
