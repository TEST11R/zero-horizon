# CP086 — pipelined post-LOCK command closure

## Contract under test

Once the authenticated owner LOCK frame is accepted, the broker must not process later requests already queued on that channel. It must revoke/wipe the data key, persist GATED, send the one final GATED receipt, close the channel, revoke session/group and self-retire.

## Deterministic pipeline fixture

The signed owner completes its real handshake and owner lease, UNLOCK and authenticated same-session PUT/GET round-trip. It then sends five complete encrypted frames without waiting for a response: LOCK, PUT, GET, UNLOCK and duplicate LOCK.

The broker handles LOCK, revokes the key lease, wipes the key and persists GATED, then blocks at a disposable-only FIFO barrier immediately before sending its final receipt. The owner releases the barrier only after all five frames have been sent. Thus, at release, the four follow-up frames are already queued in the socket receive path while the broker is held after LOCK acceptance.

The owner must receive exactly one authenticated OK state=GATED response and then observe a failed second receive/EOF with destroyed channel state. Any further response is a test failure. This verifies the queued requests did not receive responses after the final LOCK receipt.

## Observed result

- Oracle Linux 7.0.0-1017 AArch64 QEMU TCG: 3/3 fresh pipeline boots.
- Expanded runner compatibility: 1/1 each for normal UNLOCK/close, CP083 delivered receipt, CP084 abandoned receipt and CP085 partial receipt.
- Full Zero build, portable suite, native lifecycle suite, CP081–CP086 source-custody assertions and 36-command BPF enum check: PASS.
- Evidence: zero-core/tests/results/cp086-lock-pipelined-command-close-20261222/.

## Remaining race dimensions

This is one owner connection with four full queued commands. It does not prove concurrent client behavior, cross-connection ordering, arbitrary socket-buffer pressure, every partial-frame cut point, transport flush/ack ambiguity, FIN/RST/half-close, LOCK-before-acceptance, replay/reconnect or crash points. This is not full LOCK protocol or release closure.
