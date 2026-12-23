# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**External dependency status:** [docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md](docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md)
**x86-64 guest qualification:** [docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md](docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md)
**CP147 task-kill/Guardian follow-up:** [docs/CP147-TASK-KILL-TASK-STORAGE-ENFORCEMENT.md](docs/CP147-TASK-KILL-TASK-STORAGE-ENFORCEMENT.md)
**CP148 untracked-target positive control:** [docs/CP148-UNTRACKED-TASK-SIGNAL-POSITIVE-CONTROL.md](docs/CP148-UNTRACKED-TASK-SIGNAL-POSITIVE-CONTROL.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Historical milestone register:** [MILESTONES-DETAILS-ARCHIVE.md](MILESTONES-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP148; AArch64 build/portable/source-custody and x86-64 cross-build pass; current-source x86 TCG 3/3 + 3/3)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP142–CP148

- **CP142:** wrong caller subject/generation and capability-domain/subject/generation/expiry/proof-digest/MAC tampering rejected; failed checks leave authority unchanged.
- **CP143:** public recovery-journal completion refuses tampered capabilities and mismatched subject/generation without appending RECOVERED or advancing journal state.
- **CP144:** secret-memory capability binding rejects NULL, accepts same-mapping idempotency, rejects alternate mapping with EALREADY and leaves it untouched.
- **CP145:** exact broker fork inventory is enforced; daemon fork remains before secretmem setup and all post-secretmem child paths unmap inherited broker secret/identity pages.
- **CP146:** complete Zero Core x86-64 cross-build passed; 18 current-source QEMU TCG boots passed across six lanes: full seal initialization, Guardian owner-death, task-free cleanup, full-capacity cleanup, concurrent Guardian reaping and primary/standby failover.
- **CP147:** task-kill BPF follows direct protected-PID map misses into TASK_STORAGE, so enrolled workload descendants cannot bypass owner/Guardian signal checks. The x86 arm-success fixture registers a live Guardian before ARM; held workloads are owner-released before supervisors receive their namespace-filter check. Current-source x86 TCG: 3/3 full-seal-init and 3/3 Guardian-backed arm-success.
- **CP148:** complementary positive control proves that both protected supervisors can send SIGCONT to the same live, genuinely untracked host task. The foreign target is not registered in the protected-PID map. This preserves the TASK_STORAGE-miss allow behavior while CP147's protected-workload SIGTERM/SIGKILL denial remains enforced.
- **Verification:** CP148 AArch64 `make -j2 all`, `make test-portable`, source-custody checker and complete x86-64 `all` cross-build passed. Current-source x86 TCG full-seal-init 3/3 and Guardian-backed arm-success 3/3 pass; every arm boot includes both CP147's protected-target denial and CP148's untracked-target signal success. Raw/compressed logs and persisted-input hashes are stored in the CP148 evidence bundle.
- **Adjacent suites:** full Mini Horizon V2 offline CI passed; Zero process-lifecycle prototype passed all 13 scenarios normally and under ASan+UBSan. Its enrollment/arm callbacks remain test stubs and are not production BPF/Zero wiring.
- **Dependency refresh:** SSDB GRID, Arcum Auth and Arcum Horizon source pins and qualification limits are recorded in the dependency audit linked above.

## Project status — NOT production-complete

ZH-013, ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

CP148 does not close native x86 hardware/KVM, Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical installed SSDB/Auth services, AMF/ANP deployment, Zero-managed Mini Horizon production composition, live Arcum Horizon acceptance, Terminal V4 pilot or signed release/update/rollback/operations. QEMU TCG, process kill/reopen and portable tests are not substitutes for those gates.

## Earlier detailed notes

The previous full ZH-000–ZH-015 register is preserved in `MILESTONES-DETAILS-ARCHIVE.md`. The previous detailed remaining-work acceptance plan is preserved in `docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md`. Scoped CP081–CP147 evidence remains in `checkpoints/LATEST.md`, the history files and TRYOUTS ledger. See `checkpoints/history/ZH-CP-148-2026-12-23.md` for the latest incremental milestone.
