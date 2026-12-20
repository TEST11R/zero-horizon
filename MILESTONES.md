# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**Last reviewed:** 2026-12-20 (CP-058 deterministic held-fork and fan-in qualification)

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
| ZH-015 | Kernel-backed protected-process group admission | **PARTIAL — two-pass group teardown, atomic admission close/drain and deterministic held-fork race pass in disposable AArch64 QEMU; bounded-reaper and broader lifecycle/security qualification remain open** | Production BPF command mediation, BTF TASK_STORAGE admission, shared 64-token spawn budget, signed broker/owner lease, fs-verity manifest and local recovery journal exist. CP-051 same-channel post-LOCK denial passed 3/3 AArch64 QEMU TCG boots. CP-053 adds signed fixed 24-hour supervisor TTL, BPF deny-new-task at expiry, inherited child deadline and absolute-deadline broker frame receive. CP-054 proves known-PID teardown. CP-055 adds pinned two-pass BPF task iteration: matching supervisor records are marked REVOKED, matching supervisor/workload tasks are signaled using referenced task_struct objects, expiry and LOCK/channel-close call the reaper, and a broker that is itself the supervisor retires only after key handling and the group audit. CP-056 adds a packed close-bit/in-flight-count state map, bounded task_alloc reservation CAS, task_struct-keyed pending records, idempotent sched_process_fork/task_free completion hooks, and a fail-closed five-second drain before the SIGKILL pass. CP-057 adds 16 real-kernel transient fork/exit/waitpid cycles before expiry; lifecycle-churn QEMU TCG passes 3/3 with explicit drain marker and supervisor/workload reaping. Still open: iterator scans all tasks (not bounded by group size); broader failed-fork/task_free, exit/reap, PID/TID, namespace, clone3 and larger high-fan-in qualification; fixed signed TTL has no in-place renewal; durable owner/replay lifecycle; trusted host-root anti-rollback; physical power-loss; normal production KVM/Firecracker/jailer and host attestation; native x86 host and independent kernel/BPF review. |

## CP-050–CP-058 focused engineering batch

The focused work is recorded in CP-050 LOCK and SSDB witness custody acceptance on work/zh050-lock-witness-authority. CP-051 implemented the LOCK/session close boundary and passed same-channel post-LOCK denial on 3/3 AArch64 QEMU TCG boots. CP-052 integrated the draft SSDB Batch 402 publisher-bound witness policy into a separate Mini Horizon test pin and passed disposable live service-recovery tests; canonical SSDB remains unchanged and ZH-008 is BLOCKED. CP-053 adds signed fixed supervisor TTL, kernel deny-new-task and absolute broker frame receive. CP-054 proves known-PID teardown. CP-055 adds two-pass automatic task discovery, supervisor lifecycle revocation and referenced-task SIGKILL delivery. CP-056 adds the atomic admission close/count barrier, task_struct-keyed pending tracking, idempotent success/failure completion hooks and a fail-closed drain before the kill pass. Its portable close-race test passes and the Oracle 7.0.0-1017 AArch64 QEMU matrix passes full-seal-init 3/3, arm-success 3/3 and lease-expiry with the explicit drain marker 3/3. CP-057 adds 16 transient real-kernel fork/exit/reap cycles before lease expiry and passes 3/3. CP-058 adds a deterministic userfaultfd-held real fork after task_alloc reservation, verifies CLOSED/in-flight drain and supervisor/child reaping on 3/3 fresh AArch64 QEMU TCG boots, and adds a 16-way concurrent fork/exit/reap wave to the lease-expiry matrix (3/3). A forced post-reservation copy failure also returns ENOMEM, deletes the pending key, releases exactly one ticket and leaves the subsequent task_free completion unable to double-decrement; its expiry/revoke matrix passes 3/3. ZH-015 remains PARTIAL: the bounded group index, broader failed-fork/task_free/exit/PID/TID/namespace lifecycle, durable recovery, host/provider anti-rollback and independent review remain open. See docs/CP-052-SSDB-BATCH-402-INTEGRATION.md, docs/CP-053-SUPERVISOR-LEASE-EXPIRY.md, docs/CP-054-OWNER-DESCENDANT-TEARDOWN.md, docs/CP-055-AUTOMATIC-GROUP-TEARDOWN.md, docs/CP-056-ATOMIC-TASK-ADMISSION-DRAIN.md and docs/CP-058-HELD-FORK-AND-FAN-IN-QUALIFICATION.md.

## Dependency order — refreshed at CP-058

1. Reconcile the threat model and accept/revise ADR-0001; complete the remaining LOCK-before/after-receipt, disconnect, flush, replay, repeated reconnect and queued-command race tests.
2. ZH-015: CP-055 implements two-pass task iteration, CP-056 adds atomic admission closure and drain-before-kill, CP-057 adds sequential lifecycle churn, and CP-058 proves a real held-fork/revoke interleaving plus 16-way admission fan-in in disposable AArch64 QEMU TCG. Still required: bounded trusted group index; broader failed-fork/task_free/exit/reap/PID/TID/namespace/clone3 lifecycle; stale-generation/restart and owner-death recovery; host/provider anti-rollback; and independent kernel/BPF review.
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
