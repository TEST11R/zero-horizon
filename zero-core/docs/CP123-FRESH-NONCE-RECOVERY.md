# CP123 — fresh-nonce recovery after ambiguous UNLOCK acknowledgement

## Problem

After an owner-signed UNLOCK has been durably claimed but the broker dies
before acknowledging it, the old request must remain consumed. Blind retry
with the same nonce must not unlock again. The owner also needs a safe route
to resume service without rolling back or deleting replay history.

## Scenario

CP123 uses the CP122 crash cutpoint: the broker has claimed the old nonce,
sets in-memory g_key_held and writes KEY_HELD/key_held=1 to its status file,
then exits before returning the owner ACK. The owner saved the exact old
request but observes a failed unlock command.

A new broker starts with the same runtime and volume. It ignores stale
KEY_HELD status, reports GATED/key_held=0, and rejects the exact old request
as ERR replay. The owner then creates a fresh signed request using a distinct
nonce. That request succeeds and returns OK state=KEY_HELD. The journal
contains both the old consumed digest and the fresh accepted digest.

## Acceptance

Three consecutive real owner/broker disposable-lab runs passed. The run
checks the old request is replay-denied, the fresh owner CLI call succeeds,
the broker reports KEY_HELD/key_held=1 after the fresh request, and both
nonce digests remain present. The CP121/CP122 crash hooks remain compiled
only into the ARCUM_TEST_HOOKS broker-test binary.

## Boundary

This is same-host process-restart and nonce-rotation evidence. It does not
prove physical power-loss/controller-cache durability, provider snapshot
rollback resistance, TPM-backed anti-rollback, or production host isolation.
