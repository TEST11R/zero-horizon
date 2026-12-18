# Arcum Zero — Unified Repository

This repository is the consolidated engineering home for Arcum Zero.

## Architecture

- **Arcum Zero Core** owns security authority, isolation, authentication, and protected execution.
- **Mini Horizon** is an integrated Arcum Zero runtime component responsible for capabilities, providers, application registration, scheduling, workers, and orchestration.
- **SSDB** provides persistence; it is not the security authority.
- Applications such as Arcum Terminal consume authorized capabilities through Mini Horizon.

## Migration status

Mini Horizon V2 has been imported under `components/mini-horizon/` from `implementation/continuous-build` at commit `8df788899e5a81c894a35b4418312a3dabb5cf78`. The import is a Git subtree merge, so the complete source branch ancestry is retained in this repository.

The source import is complete; runtime integration with Zero Core, authenticated authority wiring, provider isolation qualification, and end-to-end qualification remain separate engineering work. The original Mini Horizon V2 repository remains untouched as the upstream reference during migration.

Upstream source: https://github.com/TEST11R/mini-horizon-v2

## Continuation handoff

Read [ZERO-HORIZON-CONTINUATION-HANDOFF.md](ZERO-HORIZON-CONTINUATION-HANDOFF.md) before continuing cross-repository integration. It records the verified workspace state, roadmap gates, external project checkpoints, and builder instructions.

## Project checkpoint and milestone tracking

Use [MILESTONES.md](MILESTONES.md) for the top-level Zero-Horizon integration gates, [checkpoints/LATEST.md](checkpoints/LATEST.md) for the current local project checkpoint, and [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md) for test evidence. The detailed Mini Horizon component milestones remain in [components/mini-horizon/ROADMAP.md](components/mini-horizon/ROADMAP.md). Arcum Horizon is a separate standalone project and is not part of this repository.

## Arcum Zero integration investigation

Read [the source inventory](docs/ARCUM-ZERO-SOURCE-INVENTORY.md) and [proposed Zero/Mini Horizon integration ADR](docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md) before changing the security/process boundary.

Arcum Zero's pinned source and full Git history are now imported under `zero-core/`. See [the source inventory](docs/ARCUM-ZERO-SOURCE-INVENTORY.md), [the proposed Zero/Mini Horizon integration ADR](docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md), and [the latest checkpoint](checkpoints/LATEST.md) for build/test limitations and next gates.

## Zero process-lifecycle prototype

A non-production pidfd-backed process-group lifecycle prototype and tests are
kept under integration/zero-process-lifecycle/. It is deliberately separate
from Zero Core production arming; see its README and the latest checkpoint for
the exact implemented boundary and remaining kernel/security gates.

## Protected-process admission contract

The design contract for the next kernel-backed Zero process-group admission
milestone is in docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md. It is proposed
and not yet implemented.


### Disposable-kernel ZH-015 experiment

The isolated task-storage task_alloc probe and its raw QEMU guest evidence
are under integration/zero-process-lifecycle/kernel-probe/. It is an
experimental verifier/runtime proof only; no ordinary-host BPF hook is
attached and ZH-015 is still PARTIAL.
