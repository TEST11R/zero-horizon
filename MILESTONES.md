# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**External dependency status:** [docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md](docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md)
**x86-64 guest qualification:** [docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md](docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Historical milestone register:** [MILESTONES-DETAILS-ARCHIVE.md](MILESTONES-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP146; x86-64 cross-build plus 18 current-source QEMU TCG guest boots pass)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP142–CP146

- **CP142:** wrong caller subject/generation and capability-domain/subject/generation/expiry/proof-digest/MAC tampering rejected; failed checks leave authority unchanged.
- **CP143:** public recovery-journal completion refuses tampered capabilities and mismatched subject/generation without appending RECOVERED or advancing journal state.
- **CP144:** secret-memory capability binding rejects NULL, accepts same-mapping idempotency, rejects alternate mapping with EALREADY and leaves it untouched.
- **CP145:** exact broker fork inventory is enforced; daemon fork remains before secretmem setup and all post-secretmem child paths unmap inherited broker secret/identity pages.
- **CP146:** complete Zero Core x86-64 cross-build passed; 18 fresh Ubuntu 6.17.0-42 x86-64 QEMU TCG boots passed across six lanes: full seal initialization, Guardian owner-death, task-free cleanup, full-capacity cleanup, concurrent Guardian reaping and full-capacity primary/standby failover. The reusable runner now defaults to Guardian-backed ARM and refuses the obsolete Guardian-less arm-success fixture.
- **Verification:** CP145 AArch64 build/portable/source-custody results remain green. CP146 x86 cross-build exited 0 and current x86 guest matrix passed 3/3 per lane. This is QEMU TCG guest evidence, not native x86 hardware.
- **Adjacent suites:** full Mini Horizon V2 offline CI passed; Zero process-lifecycle prototype passed all 13 scenarios normally and under ASan+UBSan. Its enrollment/arm callbacks remain test stubs and are not production BPF/Zero wiring.
- **Dependency refresh:** SSDB GRID, Arcum Auth and Arcum Horizon source pins and qualification limits are recorded in the dependency audit linked above.

## Project status — NOT production-complete

ZH-013, ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

CP146 does not close native x86 hardware/KVM, Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical installed SSDB/Auth services, AMF/ANP deployment, Zero-managed Mini Horizon production composition, live Arcum Horizon acceptance, Terminal V4 pilot, or signed release/update/rollback/operations. QEMU TCG, process kill/reopen, portable tests and source-custody checks are not substitutes for those gates.

## Earlier detailed notes

The previous full ZH-000–ZH-015 register is preserved in `MILESTONES-DETAILS-ARCHIVE.md`. The previous detailed remaining-work acceptance plan is preserved in `docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md`. Scoped CP081–CP145 evidence remains in `checkpoints/LATEST.md`, the history files and TRYOUTS ledger. See `checkpoints/history/ZH-CP-146-2026-12-23.md` for the latest incremental milestone.
