# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Historical milestone register:** [MILESTONES-DETAILS-ARCHIVE.md](MILESTONES-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP141; full build, portable suite, source-custody and focused ASan+UBSan PASS on era)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP141

- **CP141:** issued generation-1 recovery capability is rejected after the authority rotates to generation 2; a fresh generation-2 capability is accepted; explicit revocation invalidates that outstanding capability; revoked generation 2 cannot be re-granted.
- **Verification:** `make -j2 all`, `make test-portable`, and `python3 scripts/check-bpf-command-custody.py` passed through CP141 on AArch64 era. The focused supervisor-lease regression passed under ASan+UBSan. See `zero-core/docs/CP130-LEASE-PROOF-CAPABILITY.md` and `zero-core/tests/results/cp130-lease-proof-capability-20261222/`.

## Project status — NOT production-complete

ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

CP141 does not close native KVM/Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical SSDB/Auth/AMF/ANP production integration, Mini Horizon production composition, Terminal V4 live pilot, or signed release/update/rollback/operations. QEMU TCG, process kill/reopen, portable tests and source-custody checks are not substitutes for those gates.

## Earlier detailed notes

The previous full ZH-000–ZH-015 register is preserved in `MILESTONES-DETAILS-ARCHIVE.md`. The previous detailed remaining-work acceptance plan is preserved in `docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md`. Scoped CP081–CP140 evidence remains in `checkpoints/LATEST.md`, the history files and TRYOUTS ledger. See `checkpoints/history/ZH-CP-141-2026-12-23.md` for the latest incremental milestone.
