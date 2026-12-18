# Zero-Horizon Checkpoint — ZH-CP-000

**Date:** 2026-12-18  
**Revision:** `ac00faa485d6d1ef54125911aa6a13c53e60bd5f` at the start of this checkpoint  
**Current branch:** `integration/mini-horizon-v2-import`  
**Stage:** **VALIDATED — unified workspace and Mini Horizon source baseline only**  
**Workspace:** `/data/zero-horizon`

## Completed

- Established `TEST11R/zero-horizon` as the unified engineering workspace for Arcum Zero plus its embedded Mini Horizon V2 component.
- Imported Mini Horizon V2 under `components/mini-horizon/` from source branch `implementation/continuous-build`, source commit `8df788899e5a81c894a35b4418312a3dabb5cf78`.
- Preserved the source branch ancestry through a subtree-style merge. The imported component contains 291 tracked files.
- Published the import to `integration/mini-horizon-v2-import`. The original `mini-horizon-v2` repository was not modified.
- Added a continuation handoff documenting product boundaries, source state, known limitations, milestones and first next assignment.
- Verified the current local workspace branch was clean and matched its remote before creating this checkpoint/tracking update.
- Recorded the distinction between the three projects: Arcum Zero is the security/execution parent; Mini Horizon V2 is the embedded local runtime; Arcum Horizon is a separate standalone project and is not imported here.

## Local verification evidence

On the `era` host, from the new workspace:

- `python3 components/mini-horizon/ci/check-component-integration.py` — PASS; 47 relative links and 18 named Rust test references verified.
- `cd components/mini-horizon && sh ci/check.sh` — exit code 0; duration 78.16 seconds.
- Rust test functions reported: 106 passed, 0 failed.
- Client template/generator Python tests: 8 passed.
- Formatting check: passed.
- Strict Clippy with warnings denied: passed.
- Optimized locked/offline release build: passed.

Full command/output summary is recorded in [TRYOUTS.md](TRYOUTS.md).

## Outstanding

- Arcum Zero Core source is not present in this new repository yet. The current root contains the README, handoff/tracking files and Mini Horizon component only.
- Runtime integration between Zero Core and Mini Horizon has not begun in this workspace.
- Zero ↔ Mini Horizon authority/embedding contract remains to be mapped and reviewed.
- The existing template is a starter/generator slice; it is not a complete hosted app runtime or qualified Python transport.
- Provider isolation/activation is not qualified.
- Canonical production Auth/AMF adapters are not activated.
- SSDB GRID service durability/recovery is not generally qualified.
- Terminal V4 is not a verified live end-to-end pilot.
- Arcum Horizon remote-workforce integration is deliberately deferred and remains a separate project.

## Decisions and rationale

1. **Keep product boundaries explicit.** Mini Horizon runs within the Zero platform boundary but does not replace Zero's security authority.
2. **Keep Arcum Horizon separate.** Its source tree, milestones and release cycle stay in its own repository. Zero-Horizon may record a future integration dependency, but it does not absorb Horizon.
3. **Use two levels of milestone tracking.** This top-level ZH tracker records cross-project Zero-Horizon integration. The imported `components/mini-horizon/ROADMAP.md` continues to own detailed Mini Horizon V2 milestones.
4. **No false qualification.** Local tests validate the imported Mini Horizon code on this host only. They do not qualify host confidentiality, runtime integration, isolation, production authority, durable storage or deployment.
5. **No production or privileged changes.** This checkpoint records repository work only. No service install/restart, host enrollment, SSH authorization update, production deployment or Zero arming was performed.

## Risks and residuals

- Arcum Zero's latest observed upstream record was T-124 and explicitly PARTIAL, not a security PASS. Re-check the current upstream HEAD/checkpoint before integration.
- Arcum Horizon's latest observed checkpoint was HZ-001 (2026-12-15), 0/11 acceptance gates closed; remote workforce H07 remains open. Re-check its current state before any adapter work.
- The imported Mini Horizon handoff contains older historical test counts. Prefer the newer BUILD-009/BUILD-010 logs, current ROADMAP and the exact ZH local test evidence above.
- Dots and the ChatGPT builder do not automatically share a filesystem. GitHub is the coordination boundary; synchronize before editing.
- The fleet enrollment installer supplied earlier was inspected but not executed; do not assume Gateway enrollment was completed.

## Next checkpoint — ZH-CP-001

**Objective:** synchronize and inventory the actual Arcum Zero source before designing the integration seam.

Acceptance criteria:

1. Fetch and verify current `TEST11R/arcum-zero` `main` HEAD and record the exact SHA.
2. Read its current README, checkpoint and tryout ledger, architecture, threat model, host-trust gates, arming sequence, build/test instructions and relevant source files.
3. Produce a concrete source-tree inventory and identify build prerequisites.
4. Map Zero's actual authority/lifecycle interfaces against Mini Horizon's current `LocalRuntime` / `LocalClient` embedding boundary.
5. List mismatches and blockers. Do not invent APIs.
6. Propose the smallest real source integration path that preserves history and leaves upstream untouched.
7. Run only applicable read-only checks until the source inventory and implementation boundary are understood.
8. Do not claim Zero Core is imported or integrated until source exists and a real composition test passes.

**Next milestone:** ZH-001.  
**Current overall state:** workspace baseline validated; product integration remains not started.
