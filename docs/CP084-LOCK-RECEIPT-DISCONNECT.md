# CP084 — LOCK receipt-abandonment teardown

## Contract under test

Once the authenticated owner LOCK command is accepted, the broker revokes the data-key lease, wipes the held data key and persists GATED before attempting the final authenticated GATED receipt. Failure to deliver that receipt must not skip owner-session revocation, protected-group teardown or broker self-retirement.

## Deterministic disposable-guest fixture

The broker's ARCUM_TEST_HOOKS build accepts a test-only FIFO path. Immediately after it revokes/wipes the held key and writes GATED, but immediately before reply_send, the broker opens the FIFO reader and waits for one release byte. The signed owner client sends LOCK over its already authenticated channel, opens the FIFO writer (which rendezvous only once the broker is at that exact point), shuts down both socket directions, closes the socket and then releases the FIFO. Consequently, the broker attempts the GATED receipt against a closed peer.

The test mode is separate from CP083's delivered-receipt probes and the default normal UNLOCK path. It is restricted to a fresh recovery journal with no injected Guardian loss. Production broker builds without ARCUM_TEST_HOOKS do not include the FIFO helper or the owner-disconnect mode.

## Acceptance and observed result

The real broker must log the explicit GATED receipt-send failure, then continue to revoke the owner session and protected group, complete the reaper and self-retire. The guest waits for a zero broker exit status and requires state=GATED plus key_held=0.

- Oracle Linux 7.0.0-1017 AArch64 QEMU TCG: 3/3 fresh disconnect-before-receipt boots.
- Default-mode normal signed UNLOCK/PUT/GET/channel-close regression: 1/1.
- Full Zero build, portable suite, native lifecycle suite, CP081–CP084 production source-custody checks, 36-command BPF enum check, shell/Python syntax and evidence hashes: PASS.
- Evidence: zero-core/tests/results/cp084-lock-receipt-disconnect-20261222/.

## Remaining race dimensions

The deterministic test covers peer disconnect after LOCK acceptance and before the GATED receipt attempt. It does not cover partial frame writes, flush ambiguity, FIN versus RST or directional half-close, a peer disappearing during frame encoding/send, LOCK-before-acceptance races, in-flight/queued request ordering, replay/reconnect or process crashes at each persistence/teardown boundary. This checkpoint is not full release qualification.
