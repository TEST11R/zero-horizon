# CP119 evidence — broker replay transaction serialization invariant

- **Date:** 2026-12-22
- **Status:** VALIDATED for current synchronous production broker dispatch.
- **API boundary at CP119:** per-operation journal flock did not make seen()+commit() an atomic transaction. CP120 subsequently added an atomic claim() operation.
- **Production path:** one broker holds exclusive broker.lock; accept loop serves each accepted connection synchronously, closes it, then accepts the next.
- **Negative guard:** source-custody checker rejects pthread_create() in broker.c and requires accept → serve_production → close control flow.
- **Verdict:** PASS for preserving the current non-concurrent replay-check/commit transaction.
- **Boundary:** CP120 closes the journal check/append race, but the broker still has shared protected DEK/channel/request state. Parallel handlers remain blocked until per-request state isolation and simultaneous authenticated-client tests pass.

The complete Zero Core portable build/test, lifecycle clean test, BPF UAPI enum check, CP056–CP119 source-custody suite, Mini Horizon CI and separate recovered-client process test passed. See regressions/, source-sha256.txt and SHA256SUMS.
