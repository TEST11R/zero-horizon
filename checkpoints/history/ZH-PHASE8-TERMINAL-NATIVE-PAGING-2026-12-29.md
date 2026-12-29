# Terminal V4 canonical test contract and filtered continuation

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Actual Rust native product build on ERA using canonical GRID engine 2e42809b6bc81d92618fc3add7f74e2e6f01724f and history client a1bad442dc705457b856f17a1f7124bac0dcef78. Initial full workspace test build failed because historical local-fixture tests attempted APIs absent from canonical libssdb, including writing fake JSON rows directly. Keep those historic fixture tests in the local development profile; do not reintroduce that database or pretend they ran against native custody.

The explicit native build propagates the native contract through store/control crates. Terminal advertises FILTERED_MATCH_PAGE only in its native profile, validates the original 64-row page cap, and maps rejected/consumed continuation to a conflict without retry. Existing aggregate Match limits and all native authority remain unchanged. Canonical physical scanning can produce an empty final page; do not equate result count with scan windows. An abandoned over-limit aggregate can leave an identical one-shot cursor active until its authority deadline; tests start explicit continuation before aggregate probes.

- Actual final native release workspace library tests 188 passed, 0 failed, 7 explicitly ignored; 10 connector, 80 control, 56 domain, 3 fleet, 3 infrastructure, 29 store, 7 updater.
- Executed separate real native filtered paging regression: 321 typed rows across six bounded physical windows, 311 visible in tenant, 10 in alternate tenant, exact native mutation adds one, oversized aggregate and page refusal, consumed and cross-tenant cursor denial. PASS 10.51s after final source formatting.
- Actual final native optimized host and worker build PASS, locked/offline (Rust 1.89 ARM64).
- Broad product strict Clippy remains open: initial run uncovered existing arcum-domain style/API lints (11; needless explicit lifetime, argument counts and large enum). No broad suppression or unverified lint claim. Canonical boundary strict Clippy passed independently in preceding checkpoint.
- Native critical Vault still refused; legacy fixtures needing the retired provision_local or local Vault are not evidence of native serving. No live deployment or signing.
