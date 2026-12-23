# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Historical milestone register:** [MILESTONES-DETAILS-ARCHIVE.md](MILESTONES-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP138–CP140; full build, portable suite, source-custody and focused ASan+UBSan PASS on era)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP138–CP140

- **CP138:** Guardian and protected-workload fork children unmap inherited broker secretmem and private identity mappings without erasing parent key bytes.
- **CP139:** one production capability-mint site is enforced inside the guarded owner-lease transition; secretmem key/state binding precedes authority initialization and listener creation.
- **CP140:** authority MAC binds the canonical authority address and is compared to a current MAC held in secretmem; copied authority objects and restoration of old same-address snapshots are denied for both capability issue and check.
- **Verification:** `make -j2 all`, `make test-portable`, and `python3 scripts/check-bpf-command-custody.py` passed through CP140 on AArch64 era. Focused ASan+UBSan tests passed for supervisor lease, lease handshake and seal recovery. See `zero-core/docs/CP130-LEASE-PROOF-CAPABILITY.md` and `zero-core/tests/results/cp130-lease-proof-capability-20261222/`.

## Project status — NOT production-complete

ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

CP140 does not close native KVM/Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical SSDB/Auth/AMF/ANP production integration, Mini Horizon production composition, Terminal V4 live pilot, or signed release/update/rollback/operations. QEMU TCG, process kill/reopen, portable tests and source-custody checks are not substitutes for those gates.

## Earlier detailed notes

The previous full ZH-000–ZH-015 register is preserved in
`MILESTONES-DETAILS-ARCHIVE.md`. The previous detailed remaining-work
acceptance plan is preserved in
`docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md`. Scoped CP081–CP137 evidence
remains in `checkpoints/LATEST.md`, the history files and TRYOUTS ledger.
See `checkpoints/history/ZH-CP-138-2026-12-23.md` for CP138–CP140.
