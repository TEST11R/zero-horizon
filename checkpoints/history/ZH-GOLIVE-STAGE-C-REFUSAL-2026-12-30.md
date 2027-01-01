# ZH go-live Stage C: Gateway refusal-boundary qualification — 2026-12-30

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Exact source

- Tested Zero Horizon: `42604bce2d534536a02b4ad06c117472ff38a972`, tree `88b2618514125d11b83a5202e6d2c260db073012`, branch `work/stage-c-gateway-vault-dispatch-fence`.
- Parent integrated baseline: `f1b0a8a0a0244ea96723fa9b946241708b8df2b9`.
- Native libssdb client: `a1bad442dc705457b856f17a1f7124bac0dcef78` (canonical SSDB GRID). Locked native Cargo profile SHA-256 `104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`. Native manifests selected only in isolated disposable source checkout as specified by the existing build profile.

## Actual ERA ARM64 qualification

Rust 1.89, locked/offline optimized native build and test binary. Initial test filter matched zero tests (not a pass claim). Listing the actual compiled tests identified the correct module filter; the same native test binary ran:

- `catalogue_match_cannot_authorize_generic_vault_dispatch`
- `current_catalogue_and_exact_provider_service_scope`
- `probe_never_dispatches_or_discloses_on_lost_current_custody`
- `probe_requires_exact_unchanged_binding_and_connector_record`
- `vault_intent_never_promotes_matching_or_crossed_pending_use`

Result: **5 passed, 0 failed, 0 ignored, 80 filtered out**. No external provider was called. Native compilation completed in 1m37s; actual tests exited 0. This is a refusal-boundary unit qualification, not active Vault consumption or stand-in provider admission.

Confidential supplemental runtime evidence (10 log/status files, all SHA-256 checks passed): `/data/zeromium-build/stage-a-guard.LlMGmoUs/verified-stage-c-d-runtime-20261230`, evidence manifest SHA-256 `e50d1fa1c85edf5a7c233c1a5ec6f370e3c1a29c411e28d6d3843de6b4c99cc1`. It also contains independent Stage D results. No raw secrets are included in this checkpoint.

## Remaining Stage C work

The owner explicitly approved work-branch implementation and isolated testing of the narrow canonical spent-proposal audit transition (kind 27) at 13:41 UTC. This is not approval for execution, release, credential disclosure, reseal or activation. The separate canonical publication and testing are pending. Actual independently witnessed consumption, qualified isolated DROID use, reseal, signed effect/closure and audit, replay negatives after restart and synthetic leak scan remain open. Existing namespace denial remains in force. Actual configured provider test not established.

Both Gateway routes remain fail-closed for credential-backed dispatch without complete trusted authority. No live deployment, service start, production ANP, R2D2 or main branch changes. Stage C remains partial.