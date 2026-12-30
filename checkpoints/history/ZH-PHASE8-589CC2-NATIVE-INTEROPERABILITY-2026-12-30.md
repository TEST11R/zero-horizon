# Phase 8 — actual native 589cc2 engine / a1bad442 client interoperability

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Exact existing components

- Canonical SSDB production source `589cc2ee802f7e682aca3e0d6eb1b2274ed567fc`,
  tree `ecdc0494e8722e292ef2ac18c652ff26443b5a46` (test-only successor of
  production-identical source `8a1e942f49349c514175c4ca278cd22a7fd6fb4c`).
- Fresh optimized ARM64 native engine SHA-256
  `749e9b5b7249538627bfd85440e046a31f5e5b133bf4083c03ba93d376565b03`;
  sibling legacy CLI SHA-256
  `324e80ece4c1afa464a9a961445d7a59ea8dc7e16273ef16b878783e20a9b236`.
  Original private evidence files were never executed or changed. Exact
  isolated copies checked against those digests; only the engine was executed
  in these tests.
- Canonical existing native client pin
  `a1bad442dc705457b856f17a1f7124bac0dcef78`, all nine files in its
  previously verified vendor checksum manifest rechecked, Rust/Cargo 1.89.0,
  locked and offline. No dependency pin or candidate selector changed.
- Terminal V4 native fixture sources `fe61f5fad53878dbb5f89ab9154fc85c4264ab47`,
  tree `b2315b4d43798ded3fa15dca04fb1d7c7086e2c7`, tracked native-profile
  lock SHA-256
  `104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`.
- Stage B existing native recovery source `57b53af1fb5df70af7aa02a15aa486842d18ffcf`,
  tree `8eaef35d61b0147aabc0804df3637dbdc6e1689d`, clean checkout,
  standalone native recovery lock SHA-256
  `1dc883f29cee564ce0b782421a14341ec1c827d59e3d9b61a8a9cc51816d7377`.

## Actual ERA ARM64 qualification

All tests used synthetic disposable Unix-socket Racks, with no TCP listeners,
customer capture, production service changes or live authority.

| Actual test on fresh 589cc2 engine bytes | Result |
| --- | --- |
| `arcum-store::directory::native_paging_tests::actual_native_filtered_pages_and_tenant_scope` (fe61f5f) | 1 passed, 0 failed, 30 filtered (10.47s) |
| `native_recovery::replica_report` (57b53af) | 1 passed, 0 failed, 4 filtered (6.32s) |
| `native_recovery::ordinary_generation_recovery_after_sigkill` (57b53af) | 1 passed, 0 failed, 4 filtered (2.62s) |

Optimized locked builds: native paging 39.57s, standalone recovery 19.28s.
The first native paging setup ran with too-long Unix socket path and failed
before records; the existing source discarded process stderr. A new isolated
mode-0700 short directory with computed 99-byte socket path was used to rerun
the exact unchanged test and engine binaries. It passed with marker:
`TERMINAL_CANONICAL_FILTERED_PAGES_PASS records=321 tenant=311 foreign=10 page_limit=64 physical_pages=6`.
Cross-tenant and consumed cursors, oversized pages and aggregate queries
were refused. The extra exact native mutation made tenant count 312.

Replica report compared two independently pinned synthetic rows per each of
four ordinary lanes. Both metadata and content digests were exact, altered
source and reference substitution refused. The ordinary recovery fixture
actually SIGKILLed and restarted its own engine process, restored four
exact ordinary records, checked the separate native read-only probe and
refused stale witness, crossed/wrong routes and ordinary Vault access.

Test artifacts SHA-256:
- Native paging test: `4d77ed747414797cdc0958650209b77ff792d5131f9bbbfc78e1d9b3325cef10`
- Native recovery test: `672a8efd6aabc123d092c63706f78c7a054da4dbe776933bd256806aab66ad7e`
- Native ordinary probe: `123453b738ece5cae0d442eea87b4c10329d950ba40cb89a1dea3a1948653811`

Ten test logs/status/binary digest records were copied into guarded ERA
`verified-stage-e-589cc2-interoperability-20261230`, checksum-verified,
manifest SHA-256
`ed818f2bb230f927d7751555ce441fccebba6ecff3059b3635780ef8728bf6fb`.
The first setup failure is preserved. After verification the isolated scratch
(640 MiB), target (203 MiB) and empty short fixture root were removed; exact
source retained, root 82%, data 84%.

## Source-equivalent prior canonical evidence is distinct

At exact canonical 8a1e942, full reception regression log
`kind30-final-reception.log`, SHA-256
`21010aa6b4cf8cde21b3668db5de36362c4f89ed00dade68ce577ba2b05dea0b`,
under guarded `verified-stage-c-kind30-8a1e942-20261230`, was independently
rechecked. It records the following actual tests passed:

- `actual_critical_cli_quarantine_readback_and_revocation_are_nonserving`
- `actual_cli_adopts_with_current_registry_recorder_and_private_pins`
- `adopted_legacy_route_requires_exact_independent_pin_then_serves_native_unix`

Those tests use Cargo-produced 8a1e942 binaries selected by
`CARGO_BIN_EXE_ssdb-legacy-stage` and `CARGO_BIN_EXE_ssdb` (the route fixture
also exercises its own native serving composition); they do not establish
bit-identical execution of the later separately preserved 589cc2 CLI.
The 589cc2 diff changes only a historical closure test under the test
module; no production source changes are introduced. No redundant rerun
or relabeling of the old canonical receipts was done here.

The canonical `mixed_version_signed_stage_80_rows_remains_quarantined`
fixture validates signed nonserving staging for 80 mixed-version rows,
not adopted native serving through the old client. A separate 80-row
signed adoption qualification is outstanding as a distinct workstream.

## Remaining scope

These three actual new tests prove narrow cross-version wire/storage
compatibility and synthetic content recovery, not actual Stage B migration,
critical Vault provider execution, live backup, owner signature, or safe
activation. No real source capture, credential use, deployment, main branch
change, production ANP or R2D2.
