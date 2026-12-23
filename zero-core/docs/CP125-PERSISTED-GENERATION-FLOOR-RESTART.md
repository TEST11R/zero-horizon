# CP125 — persisted generation-floor restoration before lease verification

## Risk

The supervisor lease verifier holds highest_generation in process memory.
After a broker restart that memory begins empty. Production startup must
restore the monotonic floor from the durable seal-recovery journal before
accepting any owner-signed supervisor lease; otherwise a previously valid
generation could become eligible again.

## Implementation invariant

The production broker already reads the seal-recovery status in
production_recovery_prepare(), sets recovery_generation to status.generation
+ 1, marks interrupted states as requiring fresh owner proof, and initializes
g_supervisor_authority.highest_generation from status.generation before the
listener accepts a channel.

## Qualification

The test combines the production seal-recovery journal with the production
supervisor-lease handshake:

1. Persist PREPARING/ARMING/ARMED generation 1.
2. Read the durable status and initialize a fresh in-memory authority as a
   restarted broker does, setting highest_generation=1.
3. Send an otherwise cryptographically valid owner-signed generation-1
   supervisor lease. The actual handshake must reject it and leave authority
   unchanged.
4. Send a fresh owner-signed generation-2 lease. The handshake must accept
   it and set the new active authority.
5. Only after generation-2 proof is accepted, close recovery generation 1
   and append PREPARING/ARMING/ARMED generation 2.

Three native repeats and an ASan+UBSan build pass.

## Boundary

This tests software process-restart reconstruction from the local durable
journal. A hostile host root/provider can still restore the entire runtime
directory to an older snapshot. Hardware monotonic anti-rollback, physical
power-loss/controller-cache tests and normal production-host attestation are
separate open gates.
