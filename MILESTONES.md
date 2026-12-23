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
**CP151 prototype seccomp baseline:** [docs/CP151-PROTOTYPE-NAMESPACE-MOUNT-SECCOMP.md](docs/CP151-PROTOTYPE-NAMESPACE-MOUNT-SECCOMP.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Historical milestone register:** [MILESTONES-DETAILS-ARCHIVE.md](MILESTONES-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP151; 14 lifecycle scenarios, 10 repeat runs, ASan/UBSan, clean GCC -fanalyzer and x86-64 cross-build)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP142–CP151

- **CP142:** wrong caller subject/generation and capability-domain/subject/generation/expiry/proof-digest/MAC tampering rejected; failed checks leave authority unchanged.
- **CP143:** public recovery-journal completion refuses tampered capabilities and mismatched subject/generation without appending RECOVERED or advancing journal state.
- **CP144:** secret-memory capability binding rejects NULL, accepts same-mapping idempotency, rejects alternate mapping with EALREADY and leaves it untouched.
- **CP145:** exact broker fork inventory is enforced; daemon fork remains before secretmem setup and all post-secretmem child paths unmap inherited broker secret/identity pages.
- **CP146:** complete Zero Core x86-64 cross-build passed; 18 current-source QEMU TCG boots passed across six lanes: full seal initialization, Guardian owner-death, task-free cleanup, full-capacity cleanup, concurrent Guardian reaping and primary/standby failover.
- **CP147:** task-kill BPF follows direct protected-PID map misses into TASK_STORAGE, so enrolled forked workload descendants cannot bypass owner/Guardian signal checks. Guardian-backed ARM and inherited namespace seccomp regressions passed on x86 TCG 3/3 + 3/3.
- **CP148:** both protected supervisors can SIGCONT a live, genuinely untracked host task; the foreign target is not registered in the protected-PID map. CP147's protected forked-workload signal denial remains enforced.
- **CP149:** a held sibling pthread has its own TASK_STORAGE WORKLOAD record but shares its supervisor's TGID. The same-TGID self-signal branch allows SIGCONT via tgkill; thread is then released and joined. No production BPF change.
- **CP150:** 16 processes sharing one genuine signed recovery capability race recovery completion. Three rounds each produce exactly one RECOVERED append and fifteen EINVAL losers; final journal is RECOVERED/generation 1/sequence 4 and later replay is refused. Test-only change.
- **CP151:** isolated userspace lifecycle launcher installs an architecture-checked inherited seccomp deny baseline before CHILD_READY. Eleven namespace/mount mutation syscalls return EACCES after exec. Fourteen lifecycle scenarios pass; ten repeat runs pass; ASan/UBSan and GCC -fanalyzer pass; x86-64 cross-build passes. Prototype-only; enroll/arm callbacks remain stubs.
- **Verification:** CP150 AArch64 full build, portable suite, ASan+UBSan, source-custody checker and x86-64 recovery-test cross-compile passed. CP151 lifecycle suite, ten repeats, ASan/UBSan, GCC analyzer and x86-64 cross-build passed. The x86 binaries in CP150/151 were not executed on native x86 hardware.
- **Adjacent suites:** full Mini Horizon V2 offline CI passed; Zero process-lifecycle prototype passed 14 scenarios under normal, sanitizer and analyzer builds. Its enrollment/arm callbacks remain test stubs and are not production BPF/Zero wiring.
- **Dependency refresh:** SSDB GRID, Arcum Auth and Arcum Horizon source pins and qualification limits are recorded in the dependency audit linked above.

## Project status — NOT production-complete

ZH-013, ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

CP151 does not establish kernel-owned atomic child admission, full syscall allowlisting, clone/clone3 namespace denial, measured immutable exec, complete workload sandboxing, native x86 hardware/KVM, Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical installed SSDB/Auth services, AMF/ANP deployment, Zero-managed Mini Horizon production composition, live Arcum Horizon acceptance, Terminal V4 pilot or signed release/update/rollback/operations. QEMU TCG, process kill/reopen, seccomp prototype tests and portable tests are not substitutes for those gates.

## Earlier detailed notes

The previous full ZH-000–ZH-015 register is preserved in `MILESTONES-DETAILS-ARCHIVE.md`. The previous detailed remaining-work acceptance plan is preserved in `docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md`. Scoped CP081–CP150 evidence remains in `checkpoints/LATEST.md`, the history files and TRYOUTS ledger. See `checkpoints/history/ZH-CP-151-2026-12-23.md` for the latest incremental milestone.
