# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Last reviewed:** 2026-12-19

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
| ZH-013 | Architecture target matrix and AArch64 qualification | **PARTIAL — native AArch64 portable suite passes** | CPUID/AES-NI code is x86-gated and the existing software AES path compiles/tests on AArch64; native AArch64 `make test-portable` and strict AEAD compile pass (ZH-T048). Still require native x86-64 regression, explicit supported-architecture matrix and additional libc/compiler qualification before multi-architecture release claims. |
| ZH-014 | Zero protected-process lifecycle prototype | **PARTIAL — shared-gate manager-owned launcher tested** | Non-production manager-owned ELF launcher, shared futex group commit, pidfd identity/reaping and 12 tests exist under integration/zero-process-lifecycle/. Strict native, ASan/UBSan, GCC analyzer and x86-64 cross-compilation pass; production security integration remains open. |
| ZH-015 | Kernel-backed protected-process group admission | **PARTIAL — task_alloc/TASK_STORAGE one-shot permit runtime proof passed in disposable Oracle 1017 guest** | ZH-T027: exact Oracle 1017 kernel booted in QEMU TCG; BTF-aware TASK_STORAGE map created; sleepable task_alloc BPF program passed verifier and attached; PIDFD update/lookup passed; child storage was visible immediately after fork; atomic permit consumption/re-arm passed; tagged descendant, legacy clone with and without CLONE_PARENT, clone3 without CLONE_PARENT, vfork and CLONE_THREAD were denied; pre-existing untracked-task fork remained allowed. Three fresh guest boots passed. Still open: remaining clone-flag and task-creation path audit beyond ZH-T031's selected clone3 matrix; ZH-T032 validates the typed map schema, ZH-T033 validates typed task_alloc inheritance/role enforcement, and ZH-T034 adds negative role/state/permit denials and ZH-T035 rejects zero group/generation/policy identity fields in disposable guests; ZH-T036 identified the production/probe authority mismatch; ZH-T037 proves BPF helper writes survive TASK_STORAGE BPF_MAP_FREEZE and ZH-T038 proves frozen typed admission consumes a pre-seeded permit and ZH-T039 proves a per-supervisor three-token budget; ZH-T040 adds a separate frozen shared group HASH counter, binds task generation/policy to group metadata, and passes two-supervisor sequential plus one-token concurrent race tests in three fresh Oracle 1017 boots; ZH-T041 tests a candidate deny-all-for-non-owner `bpf_lsm_bpf` guard in three boots and identifies production denylist gaps (MAP_CREATE/OBJ_PIN/BTF_LOAD/MAP_FREEZE fall through); ZH-T042 confirms the same guard denies a pre-existing process holding map FDs before attach and guard FDs delivered after attach through SCM_RIGHTS in three fresh boots; ZH-T043 extends shared group budget contention to eight independent supervisors/four tokens with exactly four admitted and four denied across three fresh boots; ZH-T044 proves pidfd_getfd can duplicate map/link/program FDs and procfs reveals anon_inode:bpf_link, while commands remain denied; candidate guard now binds exact pid_tgid and rejects same-TGID sibling threads; production still TGID-only; ZH-T045 adds three concurrent groups: two funded groups independently spend one token, a zero-budget group is denied despite a fourth unused group retaining three tokens, and all group generation/policy tuples are checked across three fresh Oracle 1017 boots; ZH-T046 adds all 36 distinct UAPI enum bpf_cmd values to the disposable candidate non-owner denial matrix and a Makefile-integrated enum drift checker, passing three fresh Oracle 1017 boots; CP-028 routes unmatched production BPF commands through owner mediation (8 explicit deny-all, 28 owner-mediated, 0 unrestricted default-allow); CP-029 upgrades the BPF command owner to exact frozen 64-bit pid_tgid and rejects arm from a different thread; production bytecode runtime verifier/valid-attribute matrix remains untested; owner-thread lifecycle, authenticated principal binding, other fd/pin paths and larger contention soaks remain open; BPF_F_RDONLY is unsupported for this map type; the authority model remains unselected, with authenticated supervisor identity, map-FD custody and cross-task group permit serialization unimplemented; exact task-storage reclamation timing and complete task_free/exit lifetime qualification (ZH-T029 proves numeric PID 300 reuse remains isolated by retained PIDFD identity; ZH-T030 passed 600,000 bounded concurrent lookup/exit stress calls with zero wrong values or unexpected errors), production supervisor/permit custody, group ID/generation/whole-group seal/commit, measured immutable exec, crash/reboot and adversarial qualification. Must pass before ZH-004 runtime composition. |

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
