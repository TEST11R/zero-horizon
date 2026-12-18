# Arcum Zero — Unified Repository

This repository is the consolidated engineering home for Arcum Zero.

## Architecture

- **Arcum Zero Core** owns security authority, isolation, authentication, and protected execution.
- **Mini Horizon** is an integrated Arcum Zero runtime component responsible for capabilities, providers, application registration, scheduling, workers, and orchestration.
- **SSDB** provides persistence; it is not the security authority.
- Applications such as Arcum Terminal consume authorized capabilities through Mini Horizon.

## Migration status

The Mini Horizon V2 source is being imported under `components/mini-horizon/`.
The import preserves the source files and records the upstream commit used. It does not, by itself, claim that Mini Horizon is already integrated with Zero Core or that any qualification gate has passed.

Upstream source: https://github.com/TEST11R/mini-horizon-v2
