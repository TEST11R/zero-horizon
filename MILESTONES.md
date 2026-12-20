# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Last reviewed:** 2026-12-20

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
| ZH-001 | Arcum Zero source synchronization and architecture inventory | **PARTIAL — source verified; native C tests blocked** | Read-only checkout at `8a64fd0e32a9c4b662737024da987b9be4aecc66`, 383 files; architecture-neutral tests passed; full portable C execution requires x86-64 user-mode execution. |
| ZH-002 | Provenance-preserving Zero Core integration into this workspace | **PARTIAL — imported with full Git history** | 383 files imported under `zero-core/`; source commit ancestry preserved; initial subtree hash matched upstream; 53-target x86-64 cross-build passed. Native C tests remain unexecuted on ARM64 host. |
| ZH-003 | Zero ↔ Mini Horizon authority boundary and ADR | **PARTIAL — proposed ADR plus non-production lifecycle seam** | Review and approve ADR-0001. A separate process-lifecycle prototype now tests group admission sequencing, but no production Zero/Mini Horizon authority or runtime contract is wired. |
| ZH-004 | Real embedded runtime composition | **PLANNED** | Zero starts/owns the Mini Horizon component through an actual integration seam; lifecycle, shutdown, error propagation and denial behavior are tested. No mock-only or documentation-only completion. |
| ZH-005 | V2-owned application template integrated with Zero | **PARTIAL** | Existing V2 template/generator supports Rust and Python starter/config scaffolding. Exit requires generated app validation and trusted enrollment/registration through the embedded runtime, while preserving stable app identity and product-owned code. |
| ZH-006 | App-facing SDK/adapter and typed capability invocation | **PLANNED** | Versioned, documented and tested app interface; real transport/embedding boundary for supported runtimes; typed calls, task progress/results and revocation denial. Python transport is not currently qualified. |
| ZH-007 | Provider package lifecycle and isolated activation | **PLANNED** | Independently install/verify/activate/health/drain/replace/disable/remove a provider without rebuilding Zero/Mini Horizon; least-privilege process isolation, authenticated bounded IPC and adversarial tests. Package parsing or health-only is insufficient. |
| ZH-008 | Canonical SSDB GRID persistence and recovery | **BLOCKED — SSDB qualification** | Actual pinned SSDB interface, durable restart/recovery, torn-write/replay/stale-generation and restore tests. No permanent substitute database. |
| ZH-009 | Canonical Auth and AMF authority adapters | **BLOCKED — contract review** | Verified service contracts, identity/signing custody, exact app/tenant/operation grants, revocation and fail-closed integration tests. No production fake authority. |
| ZH-010 | Terminal V4 first real application pilot | **PLANNED** | Stable app identity, signed app release/manifest, real resource grant, qualified provider and SSDB environment, authorized end-to-end operation and independent closure. Follow the component pilot acceptance checklist. |
| ZH-011 | Release, install, recovery and operations | **PLANNED** | Signed/version-pinned independent artifacts, install/update/rollback and off-host backup/restore evidence, observability/runbooks and explicit operator approval. |
| ZH-012 | Optional Arcum Horizon remote-workforce adapter | **DEFERRED / EXTERNAL GATE** | Arcum Horizon remains in its own repository. Only consider a narrow adapter after Horizon workforce milestone H07 and Auth/AMF/ANP/host qualification are reviewed. Native local execution must work without Horizon. |
| ZH-013 | Architecture target matrix and AArch64/x86-64 guest qualification | **PARTIAL — AArch64 and x86-64 QEMU runtime matrices pass** | Native AArch64 build/portable tests and Oracle 1017 AArch64 QEMU seal-init/TASK_STORAGE arm matrix pass. CP-044 adds six x86-64 Ubuntu 6.17.0-42 QEMU TCG guest boots: three full production seal-init and three mixed TASK_STORAGE arm-success, with BPF explicitly enabled in LSM ordering, BTF verified and all 15 BPF LSM hooks loaded. This closes x86-64 QEMU guest execution, but not native x86 hardware-host qualification, accelerated KVM behavior, broader distribution/kernel/libc/filesystem/namespace matrix or independent kernel/BPF review. |
| ZH-014 | Zero protected-process lifecycle prototype | **PARTIAL — shared-gate manager-owned launcher tested** | Non-production manager-owned ELF launcher, shared futex group commit, pidfd identity/reaping and 12 tests exist under integration/zero-process-lifecycle/. Strict native, ASan/UBSan, GCC analyzer and x86-64 cross-compilation pass; production security integration remains open. |
| ZH-015 | Kernel-backed protected-process group admission | **PARTIAL — production TASK_STORAGE, signed broker/owner session, recovery fault and mixed task-lifecycle pilots pass** | CP-028/029 provide 8 deny-all and 28 exact frozen pid_tgid owner-mediated BPF commands (0 default allow). CP-030/031 qualify full production init/arm and foreign-link revocation. CP-032 adds a 64-member pidfd-pinned set. CP-033 adds supervisor-lease, fs-verity and recovery primitives. CP-034 adds production sleepable bpf_lsm_task_alloc, typed TASK_STORAGE, shared atomic 64-spawn budget and descendant-aware guards. CP-035 connects owner-signed session lease and PENDING-to-authorized supervisor transition. CP-036 verifies two synchronized supervisors concurrently consume 64 tokens across fork/vfork/clone3. CP-037 runs real broker and owner in three fresh AArch64 QEMU boots through lease, BPF arm, AppArmor, Landlock, seccomp, key release and same-channel PUT/GET. CP-038 qualifies journal-seeded interrupted-session recovery; CP-041 adds short-write and fsync-ambiguity fault injection. CP-042 runs the actual broker and owner client with a volume-pinned owner-signed fs-verity executable manifest in three fresh QEMU boots. CP-043 expands the mixed workload to two supervisors, each with one pthread and 31 process descendants across fork/vfork/clone3/clone3(CLONE_PIDFD); confirms shared 64-token exhaustion, nested-spawn denial and owner SIGKILL/reap for both held descendants. Six fresh Oracle 1017 AArch64 QEMU boots pass (3 full seal-init + 3 full arm-success). CP-044 adds six x86-64 Ubuntu 6.17.0-42 QEMU TCG boots (3 full seal-init + 3 arm-success), exercising the same CP-043 source with BPF LSM active. CP-047 adds per-channel owner session revocation on socket close and a 300-second monotonic inactivity lease for the held data key, plus authenticated LOCK; three fresh AArch64 QEMU TCG runs pass the real broker/owner LOCK path. Still open: kernel TASK_STORAGE supervisor admission remains frozen/static after arm and is not dynamically expired/revoked (the userland channel/key lease does not revoke that record or already admitted descendants); durable lease lifecycle across restart; local journal is not host-root-proof anti-rollback; physical power-loss/reboot testing; full normal production KVM/Firecracker/jailer qualification and hardware attestation; arbitrary high-fan-in CAS, namespace and full task teardown races; recovery anti-rollback/key release under host adversary; native x86 hardware host qualification; independent kernel/BPF review. Must pass before ZH-004 protected runtime composition. |

## Dependency order

1. ZH-001 source synchronization and inventory.
2. ZH-002 provenance-preserving Zero Core integration.
3. ZH-003 authority boundary and ADR.
4. ZH-014 protected-process lifecycle prototype.
5. ZH-015 kernel-backed group admission, measured exec and descendant policy.
6. ZH-004 real runtime composition.
7. ZH-005 and ZH-006 application template, trusted adapter and typed invocation.
8. ZH-007 isolated provider lifecycle.
9. ZH-008 and ZH-009 canonical persistence and authority integrations, respecting each dependency's own gate.
10. ZH-010 Terminal V4 pilot.
11. ZH-011 release/operations.
12. ZH-012 remains optional, external and separately gated. ZH-013 is a cross-cutting architecture qualification gate before multi-architecture release claims.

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
