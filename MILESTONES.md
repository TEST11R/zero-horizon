# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP130–CP137; build, portable suite, source-custody and focused ASan+UBSan PASS on era)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP130–CP137

- **CP130:** caller-asserted integer recovery proof replaced with process-MAC-authenticated capability derived from the live signed supervisor lease; MAC key bound to broker memfd_secret before listener creation.
- **CP131:** mutable authority state and durable generation-floor restoration authenticated; public field tampering is rejected.
- **CP132–CP134:** ordinary LOCK/expiry wipe preserves only channel/key slots, full teardown erases the secret mapping, and an actual wipe test confirms capability validity remains tied to the current lease.
- **CP135:** Guardian fork child unmaps inherited broker secret/identity pages before exec while the parent retains them.
- **CP136:** compile-time secret-memory channel/key layout is bounded to the 4096-byte page.
- **CP137:** generation-floor tampering and attempted rollback are rejected.
- **Verification:** `make -j2 all`, `make test-portable`, and `python3 scripts/check-bpf-command-custody.py` passed through CP137 on AArch64 era. Focused ASan+UBSan logs passed for lease handshake, supervisor lease, seal recovery, recovery faults and secret-memory layout. See `zero-core/docs/CP130-LEASE-PROOF-CAPABILITY.md` and `zero-core/tests/results/cp130-lease-proof-capability-20261222/`.

## Project status — NOT production-complete

ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

In particular, CP137 does not close native KVM/Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical SSDB/Auth/AMF/ANP production integration, Mini Horizon production composition, Terminal V4 live pilot, or signed release/update/rollback/operations. QEMU TCG, process kill/reopen, portable tests and source-custody checks are not substitutes for those gates.

## Earlier detailed notes

CP081–CP129 scoped evidence and their individual boundaries remain recorded in the historical checkpoint text below. See `checkpoints/history/ZH-CP-130-2026-12-23.md` for the latest incremental milestone and the TRYOUTS ledger for individual tests.
