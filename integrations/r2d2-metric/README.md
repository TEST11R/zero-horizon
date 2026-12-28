# Governed R2D2 metric operation

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This independent Rust library consumes the R2D2 H-Bridge at
b4630aa6b6ddad1c3085d6dd483e37d244ba8f8e. It exposes a deterministic
integer mean through ai.distributed-intelligence / ai.r2d2 / metric.calc.
The result comes from MetricCalcDroid after Alpha planning and evaluation,
Omega dispatch, independent governance and audit-chain validation. It
does not implement neural inference or register a generic ai.infer route.
There is no process launcher, network listener, storage access for the
worker, CLI invocation or production activation.

The trusted embedding must supply a canonical enrolled port, a live
session resolver, the exact principal, an independent effect policy
and a dedicated H-Bridge with a registered qualified metric worker and
a fresh single-purpose omega grant. Bind once at issuance, using a
separate bridge per principal. The issuer retains custody for revocation.
Keep its logical clock current. The adapter also advances logical time
by elapsed whole seconds since binding and rejects grants longer than
60 seconds. Discard the adapter and bridge together at expiry. Do not
rebind stale logical state. The upstream governance key and identities
are lab contracts. Production key custody and enrollment are not supplied.

Publish the service as a custom write operation with metadata_digest()
and use the ordinary canonical AMF invocation scope. Host-supplied nonce
and expiry must match the external grant. The only payload field is
samples, an array of 1 to 64 signed 32-bit integers in a JSON object of
at most 1024 bytes. Mean truncates toward zero. Only the verified mean,
sample count, audit head and scoped request fingerprint are returned.

Run cargo test --locked and cargo clippy --locked --all-targets -- -D warnings
with authenticated access to the pinned sources. Tests use the real
R2D2 library with disposable identities and in-memory canonical storage.
They cover a successful calculation, mismatched input, nonce, pilot and
metadata, replay, policy veto, lost identity, expiry and grant revocation.

## Independent ERA ARM64 qualification

Exact R2D2 upstream b4630aa6b6ddad1c3085d6dd483e37d244ba8f8e,
tree 961118c5b576b2b7d3844849796e4f66bc47c904, is two commits
ahead of 981fe34a3fe81630c48b5fa1f619e8ec7d84eb46 with no divergence.
Both changed private source blobs were recovered through the authorized
repository connector and verified; the full staged tree matched the
published Git tree exactly. The private source and intermediate transfer
files were not published. The local-only Cargo directory replacement
normalizes inherited workspace package fields and same-source dependency
references without changing versions or source pins.

Rust 1.89 locked offline on ERA ARM64: all 28 upstream R2D2 workspace
tests passed, strict all-target Clippy passed. Exact Zero Horizon
90e99dfe216b7d42686006ccf6ca048ff040f329 tree
d86c24955784f9beadc195d69d4ca263d7f2485f was independently fetched
and tested with the verified real upstream dependency. Both governed
adapter integration tests passed, including exact request/replay and
independent vetoes; strict all-target Clippy passed. The calculation
is genuine deterministic governed R2D2 operation, not neural inference
or production governance enrollment. No deployed services, credentials
or panel settings were changed.

This checkpoint also preserves the separately tested ARM64 CPU host
staging evidence from d0987bf493d551a46a38eb938cf44da20c5120da.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
