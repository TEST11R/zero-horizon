# CP122 — restart after KEY_HELD state publication but before owner ACK

## Scenario

CP121 exercised process death immediately after the nonce was durably claimed
and before the broker published KEY_HELD. CP122 covers the later boundary:
the broker has accepted the DEK into protected in-memory state and written
the non-authoritative runtime status file as KEY_HELD, but dies before the
owner receives the acknowledgement.

## Test hook

Only the disposable broker-test executable is compiled with ARCUM_TEST_HOOKS.
The exact opt-in is ARCUM_E2E_CRASH_AFTER_KEY_STATE=1. The broker exits with
code 98 after g_key_held=1, after setting the secretmem marker and after
write_state("KEY_HELD"), but before reply_send(). Production broker does not
compile this hook.

## Acceptance path

1. Create owner keys and an encrypted volume using the lab broker.
2. Start broker-test with the CP122 test hook.
3. The owner sends a signed UNLOCK and preserves the exact request.
4. Require broker exit 98 and the unique CP122 marker.
5. Verify the old runtime status file says state=KEY_HELD and key_held=1.
6. Verify the nonce digest is in the atomic replay journal.
7. Restart the broker on the same runtime directory and encrypted volume.
8. Require status GATED/key_held=0. The stale state file cannot restore an
   in-memory DEK after the old process dies.
9. Replay the exact captured signed request; require ERR replay and require
   the restarted broker to remain alive.

Three consecutive real owner/broker lab runs passed. A binary string audit
confirms both the CP121 and CP122 markers exist in broker-test and neither
marker exists in the production broker.

## Boundary

This is process death/restart in one live kernel. The status file is not
authority to restore a DEK. This does not test physical power removal,
controller-cache loss, provider snapshot rollback or hardware anti-rollback.
