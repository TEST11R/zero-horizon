# Zero Horizon

**Repository:** `TEST11R/zero-horizon`  
**Purpose:** Unified application, provider and execution platform with two operating modes.

Zero Horizon has two primary runtime components, supported by a protected security foundation:

- **Mini Horizon V2 — orchestration/control component:** Application, Action and Work Module registries; capability/provider catalogues; app templates and SDK; compatibility, binding, scheduling, resource allocation, task coordination, events and recovery.
- **Zero Workload — workload execution/lifecycle component:** the common workload execution interface and lifecycle (spawn, query, stop, process identity, admission receipts and cleanup). It has a Host OS backend for Host OS mode and a Zero-native measured backend for Zero OS mode. This is a logical component boundary; it does not claim a separate daemon or repository already exists.
- **Zero Security Core — security foundation/authority:** identity admission, policy enforcement, measured workload admission, sealing, key custody, revocation and protected lifecycle in Zero OS mode. It is the authority Zero Workload relies on; it is not a third app/workforce orchestration product.

Mini Horizon V2 chooses and coordinates work. Zero Workload executes and manages workload lifecycle through the selected backend. Zero Security Core supplies the privileged security decisions in Zero OS mode. The components share identity references, task/capability models and lifecycle contracts, while privileged cryptographic and kernel authority remains compartmentalized.

## 1-Click Install

On a fresh VPS or KVM, from a checkout of this repository:

```sh
./install.sh
zero-horizon status
```

`install.sh` is on this pull-request branch. Do not curl it from `work/project-status-sync` or `main` until those branches actually contain the installer.

`install.sh` installs the Rust toolchain if `cargo` is missing, builds `mini-horizon-runtime`, `zh-module-worker` and `mini-horizon-host`, installs them plus the `zero-horizon` CLI into `/usr/local/bin`, creates `/var/lib/zero-horizon` (0700) with a persistent 32-byte `runtime.seed` (0600), and enables and starts `zero-horizon.service`. Options: `--prefix`, `--data-dir`, `--run-dir`, `--mode auto|zero-os|host-os`, `--cp167-socket`, `--no-systemd`, `--repo-dir`, `--branch`.

Startup mode (`--mode`, default `auto`):

- **auto**: if a CP167 broker socket (`/run/zero-core/supervisor.sock`, or `ZERO_HORIZON_CP167_SOCKET` / `--cp167-socket`) accepts a connection, Zero Horizon starts in **ZERO-NATIVE MODE**. That reports broker-socket reachability only. It does **not** claim live Zero OS kernel boot or measured-admission qualification. If the socket is absent, it starts in **HOST OS MODE (Zero OS not found - NOT fully Zero-activated)** and never claims Zero protections.
- **zero-os**: requires Zero OS. If the CP167 broker is missing or unreachable, the runtime fails closed with a non-zero exit and never falls back to Host OS mode.
- **host-os**: always Host OS mode, reported as not fully Zero-activated.

Once running in Zero OS mode, the runtime stays fail-closed and never silently downgrades to Host OS mode. `zero-horizon status` prints the activation state from `/run/zero-horizon/status.json`; `zero-horizon mode auto|zero-os|host-os` changes the configured mode and restarts.

## Operating modes

1. **Host OS mode — without Zero OS.** Runs on a supported existing host OS through a host execution adapter. It offers portable, host-managed execution and reports the controls actually available. It does not claim Zero OS protection, Zero measured admission or resistance to host root/kernel/hypervisor compromise.
2. **Zero OS mode — with Zero OS.** Uses the Zero-native execution adapter and Zero Security Core. It may expose Zero-specific protected workload guarantees only for the exact build, kernel, architecture and runtime path that have passed their qualification gates.

These are modes of the same Zero Horizon core and application ecosystem, not separate products. Mode selection is explicit. Zero OS mode never silently downgrades to Host OS mode, and Zero-only workloads are rejected when Zero OS is unavailable.

Every app generated from the Client App Template is expected to register its identity and actions, declare/package Work Modules, request shared capabilities and invoke work through common Mini Horizon APIs. Action/Work Module registries, Host OS invocation, and a local CP167 Zero-native Unix adapter are in source. Live Zero OS kernel boot on the 21C OS image remains open. See [Action and Work Module Architecture](docs/ACTION-AND-WORK-MODULE-ARCHITECTURE.md).

The dual-mode architecture is the current **proposed planning direction**. See [the architecture and integration plan](docs/DUAL-MODE-ARCHITECTURE-AND-PLAN.md) and [ADR-0001](docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md). ADR-0001 remains PROPOSED pending architecture/security review.

## Repository map

- `zero-core/` — imported Zero security-core source and history.
- `components/mini-horizon/` — imported Mini Horizon V2 / Horizon Execution Core source.
- `components/zero-workload/` — Zero Workload contract, Host OS backend, and fail-closed Zero-native interface.
- `docs/` — architecture decisions, source inventory, acceptance plans and integration design.
- `checkpoints/` — verified Zero-Horizon checkpoint history and evidence ledger.
- `MILESTONES.md` — top-level Zero-Horizon milestone register.

## External boundaries

- **Arcum Horizon** is a separate standalone project and repository. It is not Zero Horizon and is not imported here. Any future connection is an optional, narrow remote coordination/service adapter. Do not create a separate Zero Workforce product; the Zero Horizon execution component is Zero Workload.
- **SSDB GRID** is the intended persistence system, not a security authority.
- **Arcum Auth** is the canonical identity/authorization dependency.
- **AMF/ANP** provide separately qualified service and remote-inter-instance routing contracts.

## Build and continuation

- [Build guide](BUILD-GUIDE.md) — pinned toolchains, Mini Horizon V2 checks, Zero Core build/portable tests, and guarded QEMU guest runners.
- [Action and Work Module architecture](docs/ACTION-AND-WORK-MODULE-ARCHITECTURE.md) — why app templates exist, registry responsibilities, invocation path and implementation gaps.
- [Remote Worker, Lease and Arcum Auth architecture](docs/REMOTE-WORKER-LEASE-AND-AUTH-ARCHITECTURE.md) — worker enrollment, placement, two-part authorization, lease lifecycle, remote routing, receipts and implementation gates.
- [Continuation prompt](CONTINUATION-PROMPT.md) — canonical architecture, CP167 source-recovery instructions, implementation order, build sequence and builder discipline.

## Status and handoff

The repository's recorded checkpoint remains the one in [`checkpoints/LATEST.md`](checkpoints/LATEST.md); do not replace its ZH-CP numbering with a separate Zero App CP number. CP167 text source is reconciled on this branch; live Zero OS QEMU/hardware boot remains open. See [the remaining-work plan](docs/REMAINING-WORK-PLAN.md).

[Continuation handoff](ZERO-HORIZON-CONTINUATION-HANDOFF.md) is a historical snapshot; use the current milestone register and remaining-work plan for current architecture and planning.
