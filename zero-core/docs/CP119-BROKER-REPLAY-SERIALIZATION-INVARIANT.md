# CP119 — broker replay transaction serialization invariant

## Important distinction

The nonce journal's shared/exclusive flock protects each individual read or
append operation. At CP119, the higher-level sequence seen(nonce) →
verify/decrypt → commit(nonce) was not atomic. CP120 subsequently added
claim(), which makes duplicate detection plus durable append one atomic
journal transaction.

The current production broker is single-process, protected by an exclusive
broker.lock in its runtime directory. Its accept loop is synchronous: it
accepts one connection, calls serve_production() to handle that connection,
closes it, and only then accepts another. At CP119, the replay check and later commit therefore could not overlap
another accepted connection in this broker. CP120 now removes that journal
race with atomic claim(), but the broker remains synchronous because its
protected DEK, channel object and request buffers are shared globals rather
than per-connection state.

## Source-custody guard

The source checker requires the exact synchronous accept/serve/close flow
and rejects pthread_create() in broker.c. This makes the architectural
dependency visible and prevents a casual thread-pool refactor from silently
weakening the replay transaction.

## Required before parallelization

Any future concurrent connection dispatcher or multiple broker processes
sharing a runtime must still:
1. Give each in-flight UNLOCK request isolated key material and state; the
   current broker uses a shared protected secret mapping and is not a
   concurrent request context.
2. Add simultaneous same-nonce and different-nonce broker end-to-end negative
   tests, including process crashes between claim, decryption, key publication
   and acknowledgement.
3. Prove one claimant succeeds, all duplicate claimants are refused as replay,
   no request shares or overwrites another request's secret, and an uncertain
   outcome never permits replay.

The journal primitive and same-host process races are now covered by
CP120; that does not by itself qualify concurrent broker handlers.

CP119 does not claim those future concurrency properties. It qualifies and
locks down the current synchronous design.
