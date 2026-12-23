# CP126 — restart from RECOVERED before the next supervisor lease

## Scenario

CP125 tests restart while the previous generation is still ARMED. CP126
covers the other crash window: the previous generation has already been
durably marked RECOVERED, but the broker process dies before the next owner
session has received a lease.

## Expected production ordering

For a RECOVERED journal state, production_recovery_prepare() computes the
next generation and appends PREPARING before listener acceptance. It restores
the in-memory supervisor lease high-water mark from the previous durable
generation. The next channel still needs a fresh owner-signed lease for the
new generation; a lease for the old generation remains replay.

## Qualification

The test uses the production recovery-journal and signed supervisor-lease
components:

1. Persist PREPARING/ARMING/ARMED/RECOVERED generation 1.
2. Read durable status and initialize fresh in-memory authority with
   highest_generation=1.
3. Append PREPARING generation 2 as startup does for RECOVERED.
4. Send a valid owner-signed generation-1 lease; require denial without
   authority mutation.
5. Send fresh owner-signed generation-2 lease; require acceptance.
6. Only then append ARMING and ARMED generation 2.

Three native repeats and ASan+UBSan pass.

## Boundary

This is component-level same-host process-restart simulation. It does not
prove resistance to host/provider snapshot rollback of the complete runtime
directory or physical power-loss/controller-cache durability.
