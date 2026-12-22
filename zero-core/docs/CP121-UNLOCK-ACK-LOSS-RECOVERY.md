# CP121 — owner UNLOCK acknowledgement-loss crash recovery

## Scenario

A valid owner-signed UNLOCK is accepted far enough for its nonce to be
atomically claimed and durably synced, but the broker process dies before
publishing KEY_HELD or returning an ACK. The owner therefore cannot know
whether the operation committed. Retrying the same request must never unlock
the volume a second time.

## Test hook

Only the disposable arcum-broker-test is compiled with ARCUM_TEST_HOOKS.
When the exact environment opt-in ARCUM_E2E_CRASH_AFTER_NONCE_CLAIM=1 is
present, the broker exits with code 97 immediately after nonce_claim()
returns success and before g_key_held = 1, write_state("KEY_HELD") or the
owner response. Production arcum-broker does not compile this hook.

## Acceptance path

1. Create an owner key and an encrypted volume with the real lab broker.
2. Start arcum-broker-test with the one-shot crash hook.
3. Ask the real owner CLI to UNLOCK using a fixed nonce and --dump-request.
4. Require the owner command to fail due to the broker's lost response, and
   require the broker to exit with code 97 at the exact marker.
5. Independently hash the 32-byte nonce and require the digest to be in the
   fsync'd journal.
6. Restart a fresh broker against the exact same runtime directory and volume.
7. Require status state=GATED and key_held=0.
8. Replay the exact captured signed request; require ERR replay and require
   the restarted broker to remain alive.

Three consecutive real owner/broker lab runs passed. A binary string audit
confirms the unique crash marker is present in arcum-broker-test and absent
from production arcum-broker.

## Boundary

This proves same-host process-death/restart behavior with the same live host
kernel and local filesystem. It does not test physical power removal,
controller-cache loss, provider snapshot rollback or hardware anti-rollback.
