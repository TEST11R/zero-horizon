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
