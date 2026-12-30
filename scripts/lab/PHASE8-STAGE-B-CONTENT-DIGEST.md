# Stage B ordinary content commitment (source draft)

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This diagnostic extends the existing signed/pinned ordinary source replica audit
with complete authenticated singleton projection pages at the existing 256-row
source limit. No endpoint record, page, request, response or write/batch limit
is increased. Each lane/table reports source and destination row counts and
SHA-256 of the canonical table ID, schema revision, column width and ordered
row IDs, exact versions and typed values. The domain is
`ZH-terminal-ordinary-table-content-v1\0`. Lengths and integer fields are
big-endian, scalar tags distinguish null, Boolean, Integer, Text, Bytes,
Reference; text/byte strings are length framed. A final delimiter and count
commit the complete sequence. No plaintext or signer is returned.

It reuses the existing independently pinned source files, route identities,
fresh witness and signed generation/schema checks; each page must carry the
same generation, with strictly advancing cursor. A missing, extra or changed
row changes the digest. Nonprogress, malformed row/page, projection refusal,
old epoch references, schema mismatch or exceeding the existing bound never
produce a partial destination digest as if complete. The final current
snapshot and all existing independent witness rechecks remain mandatory.

The new `all_content_exact` and table-level `content_comparison` are diagnostics.
Existing `all_exact` and the bounded native exact-history comparison remain
unchanged; content equality does not grant serving, write, activation,
credential access or authorize a larger write batch. The Vault lane stays
outside ordinary audit. This is not an active critical Vault descriptor or
a real acknowledged application write proof.

Source-only while Stage A build guard is blocked. Added three focused unit
tests for typed exact comparison, missing/extra/mutated values/versions, invalid
pagination, bounds and refusals; extended existing four-lane native synthetic
fixture to assert matching digest/count and nonplaintext mismatch. No build,
Clippy or tests have been executed for this change.

After guard passes, isolated source-only qualification:
```sh
cargo test --locked --offline --release --manifest-path integrations/terminal-native/Cargo.toml --lib migration::report::tests
cargo clippy --locked --offline --release --manifest-path integrations/terminal-native/Cargo.toml --all-targets -- -D warnings
```
With the exact already authorized isolated engine, run the existing
`replica_report` native regression and separately `ordinary_generation_recovery_after_sigkill`.
Use real current externally pinned source/last acknowledged evidence only after
Stage A is accepted; no live migration or listener activation is authorized by
this report.
