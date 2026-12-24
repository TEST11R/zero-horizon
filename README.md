# Zero Horizon

**Repository:** `TEST11R/zero-horizon`  
**Purpose:** Unified application, provider and execution platform with two operating modes.

Zero Horizon is one architecture with a shared application ecosystem and two tightly integrated responsibilities:

- **Zero Security Core** — identity admission, policy enforcement, measured workload admission, sealing, key custody, revocation and protected lifecycle.
- **Horizon Execution Core** — application and provider catalogues, capability discovery/binding, scheduling, task lifecycle, recovery and resource allocation. The Mini Horizon V2 Rust source under `components/mini-horizon/` is its current implementation foundation, not a separate product boundary.

The components share identity references, task/capability models and lifecycle contracts. Privileged cryptographic and kernel authority remains compartmentalized; orchestration and provider code do not receive unrestricted security authority.

## Operating modes

1. **Host OS mode — without Zero OS.** Runs on a supported existing host OS through a host execution adapter. It offers portable, host-managed execution and reports the controls actually available. It does not claim Zero OS protection, Zero measured admission or resistance to host root/kernel/hypervisor compromise.
2. **Zero OS mode — with Zero OS.** Uses the Zero-native execution adapter and Zero Security Core. It may expose Zero-specific protected workload guarantees only for the exact build, kernel, architecture and runtime path that have passed their qualification gates.

These are modes of the same Zero Horizon core and application ecosystem, not separate products. Mode selection is explicit. Zero OS mode never silently downgrades to Host OS mode, and Zero-only workloads are rejected when Zero OS is unavailable.

The dual-mode architecture is the current **proposed planning direction**. See [the architecture and integration plan](docs/DUAL-MODE-ARCHITECTURE-AND-PLAN.md) and [ADR-0001](docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md). ADR-0001 remains PROPOSED pending architecture/security review.

## Repository map

- `zero-core/` — imported Zero security-core source and history.
- `components/mini-horizon/` — imported Mini Horizon V2 / Horizon Execution Core source.
- `docs/` — architecture decisions, source inventory, acceptance plans and integration design.
- `checkpoints/` — verified Zero-Horizon checkpoint history and evidence ledger.
- `MILESTONES.md` — top-level Zero-Horizon milestone register.

## External boundaries

- **Arcum Horizon** is a separate standalone project and repository. It is not Zero Horizon and is not imported here. Any future connection is an optional, narrow remote-workforce/service adapter.
- **SSDB GRID** is the intended persistence system, not a security authority.
- **Arcum Auth** is the canonical identity/authorization dependency.
- **AMF/ANP** provide separately qualified service and remote-inter-instance routing contracts.

## Status and handoff

The repository's recorded checkpoint remains the one in [`checkpoints/LATEST.md`](checkpoints/LATEST.md); do not replace its ZH-CP numbering with a separate Zero App CP number. The owner supplied a CP167 Zero App / Zero Core handoff (`0fba671`) as an external integration input; its source/evidence still require reconciliation and verification in this workspace. See [the remaining-work plan](docs/REMAINING-WORK-PLAN.md).

[Continuation handoff](ZERO-HORIZON-CONTINUATION-HANDOFF.md) is a historical snapshot; use the current milestone register and remaining-work plan for current architecture and planning.
