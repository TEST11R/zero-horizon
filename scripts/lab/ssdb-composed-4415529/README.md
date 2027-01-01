# Synthetic canonical SSDB pair composition

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This fixture does not implement or alter the engine. It qualifies the exact
selected SSDB source inputs against both pinned direct-client APIs in
isolated ERA only. No real origin, serving authority, account, credential,
production ANP or provider activation is authorized by these results.

The archived 567fd0b manifest supplies all 243 exact original Git blob/mode
inputs; selected 4415529 is its one-commit documentation-only successor
confirmed by GitHub compare. The two binaries were first built from the
unmodified input archive with Rust 1.89, locked/offline/release, then the
single test-only source `composed_legacy_80.rs` was added to
`crates/ssdb-reception/tests` of an isolated source copy. Pair hashes
were confirmed unchanged after both test runs.

Two standalone probes used `client-probe-final.rs` as `src/main.rs`,
respective supplied manifest/lock, and pre-existing exact vendor package.
The existing native lock for each pin contained every dependency version
and checksum, excluding the fixture package itself. See pin provenance.
The three run scripts are the exact observed ERA runners, not general
installation scripts. They require the original separately guarded
private synthetic fixture root, toolchain and disk checks. Do not run
them against real or live data. Direct AMF libssdb API compatibility is
not a qualification of the complete AMF runtime.

Both tests failed closed if the source config/signature, owner public
key pin, destination witness, route pin, schema, migration plan, stale
epoch or stale authority was wrong. A signed adoption alone explicitly
does not authorize serving. Actual route registration required the
separate witnessed target checkpoint and new registry authorization
checkpoint. The native engine then served the adopted data in a private
Unix socket. Native bounded four-row projection pages from the exact
pinned client read all records and enforced a fixed current generation.

The initial fixture's unsupported 60-second registry authorization was
correctly refused; the canonical five-second registry pin was restored,
leaving the separate 60-second source adoption expiry. The next attempted
16-row page was correctly refused by the enrolled four-record limit.
Both failed fixtures and logs are included in the private evidence.
No product authority checks or limits changed.
