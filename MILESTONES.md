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
**CP149 same-TGID sibling-thread control:** [docs/CP149-SAME-TGID-SIBLING-THREAD-SELF-SIGNAL.md](docs/CP149-SAME-TGID-SIBLING-THREAD-SELF-SIGNAL.md)
**CP150 recovery completion concurrency:** [docs/CP150-RECOVERY-CAPABILITY-COMPLETION-RACE.md](docs/CP150-RECOVERY-CAPABILITY-COMPLETION-RACE.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Historical milestone register:** [MILESTONES-DETAILS-ARCHIVE.md](MILESTONES-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP150; AArch64 full build/portable/sanitizer and x86-64 recovery-test cross-compile pass)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP142–CP150

- **CP142:** wrong caller subject/generation and capability-domain/subject/generation/expiry/proof-digest/MAC tampering rejected; failed checks leave authority unchanged.
- **CP143:** public recovery-journal completion refuses tampered capabilities and mismatched subject/generation without appending RECOVERED or advancing journal state.
- **CP144:** secret-memory capability binding rejects NULL, accepts same-mapping idempotency, rejects alternate mapping with EALREADY and leaves it untouched.
- **CP145:** exact broker fork inventory is enforced; daemon fork remains before secretmem setup and all post-secretmem child paths unmap inherited broker secret/identity pages.
- **CP146:** complete Zero Core x86-64 cross-build passed; 18 current-source QEMU TCG boots passed across six lanes: full seal initialization, Guardian owner-death, task-free cleanup, full-capacity cleanup, concurrent Guardian reaping and primary/standby failover.
- **CP147:** task-kill BPF follows direct protected-PID map misses into TASK_STORAGE, so enrolled forked workload descendants cannot bypass owner/Guardian signal checks. The x86 arm-success fixture registers a live Guardian before ARM and tests inherited namespace seccomp; current-source x86 TCG passes 3/3 full-seal-init and 3/3 Guardian-backed arm-success.
- **CP148:** both protected supervisors can SIGCONT a live, genuinely untracked host task. The foreign target is not registered in the protected-PID map. This preserves the TASK_STORAGE-miss allow behavior while CP147's protected forked-workload signal denial remains enforced.
- **CP149:** a held sibling pthread has its own TASK_STORAGE WORKLOAD record but shares its supervisor's TGID. The supervisor's same-TGID self-signal branch allows SIGCONT via tgkill; the thread is then released and joined. This is a positive control, not a production BPF change or test of terminating signals against sibling threads.
- **CP150:** 16 processes sharing one genuine signed recovery capability race the public recovery-completion API against one ARMED journal. Three rounds each produce exactly one RECOVERED append and fifteen EINVAL losers; the final record is RECOVERED/generation 1/sequence 4 and a later replay is refused. This is a test-only checkpoint; no production source or BPF policy changed.
- **Verification:** CP150 AArch64 full build, complete portable suite, ASan+UBSan with leak detection, source-custody checker and x86-64 recovery-test cross-compile passed. The x86 binary was compiled and inspected but not executed on native hardware.
- **Adjacent suites:** full Mini Horizon V2 offline CI passed; Zero process-lifecycle prototype passed all 13 scenarios normally and under ASan+UBSan. Its enrollment/arm callbacks remain test stubs and are not production BPF/Zero wiring.
- **Dependency refresh:** SSDB GRID, Arcum Auth and Arcum Horizon source pins and qualification limits are recorded in the dependency audit linked above.

## Project status — NOT production-complete

ZH-013, ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

CP150 does not close native x86 hardware/KVM, Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical installed SSDB/Auth services, AMF/ANP deployment, Zero-managed Mini Horizon production composition, live Arcum Horizon acceptance, Terminal V4 pilot or signed release/update/rollback/operations. QEMU TCG, process kill/reopen and portable tests are not substitutes for those gates.

## Earlier detailed notes

The previous full ZH-000–ZH-015 register is preserved in `MILESTONES-DETAILS-ARCHIVE.md`. The previous detailed remaining-work acceptance plan is preserved in `docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md`. Scoped CP081–CP149 evidence remains in `checkpoints/LATEST.md`, the history files and TRYOUTS ledger. See `checkpoints/history/ZH-CP-150-2026-12-23.md` for the latest incremental milestone.
