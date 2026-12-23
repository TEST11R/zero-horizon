# CP129 — proof-gated recovery-completion call-order guard

## API trust boundary

The seal-recovery journal does not independently verify Ed25519, owner
identity or supervisor leases. Its completion argument is now named
owner_proof_verified and is explicitly a caller assertion. A value other
than 1 is refused with EACCES.

## Production broker ordering

The production broker must only pass 1 to the recovery journal after it has:
1. completed the authenticated owner channel and required the channel's
   supervisor_lease_verified marker;
2. checked the current supervisor lease against the actual authority object,
   authenticated subject PID/TGID and lease generation;
3. verified that the lease generation is exactly the recovery generation
   being prepared; and
4. entered the fresh-owner-proof-required recovery branch.

That proof-gated completion must occur before starting and arming the next
recovery generation. The source-custody checker enforces the order inside
production_arm_after_owner_lease() and requires exactly one call site in
broker.c. It fails if a second unguarded production call is introduced or
if the call moves before any of the prerequisites.

## Qualification

The source-custody checker through CP129 passes, and the Zero Core portable
build/test passes. CP125/126 provide the dynamic signed lease/journal
integration tests: stale prior generation is denied, fresh higher generation
is accepted, and journal progression follows that proof.

## Boundary

This is a source-structure guard plus an explicit API contract, not formal
verification against arbitrary in-process C callers that may lie about the
integer argument. Production authority remains the broker's current signed
supervisor lease check. No host/provider anti-rollback or hardware guarantee
is implied.

 
## CP130 follow-on status

CP130 supersedes the caller-asserted integer API with the signed-lease
capability contract. See CP130-LEASE-PROOF-CAPABILITY.md for the
implementation, secret-memory custody, later negative controls, verification
and remaining trust boundaries. CP129 remains the historical checkpoint
describing the call-order guard before that API hardening.
