# CP105 — idle incomplete pre-auth handshake timeout and listener recovery

- Date: 2026-12-22
- Status: VALIDATED, 3/3 fresh AArch64 QEMU TCG guest boots.

A disposable owner sends only the initial one-byte `A` magic prefix of the fixed 40-byte owner HELLO and leaves the AF_UNIX connection idle for seven seconds. The broker now uses one absolute five-second `CLOCK_MONOTONIC` deadline for the complete handshake, so it rejects the idle prefix with `ETIMEDOUT` (`errno=110`). The same owner process then reconnects and completes the valid signed owner/lease handshake, SESSION/UNLOCK, same-channel PUT/GET and orderly close. Each run verifies owner-session revocation, `state=HALTED` and `key_held=0`.

Evidence: `zero-core/tests/results/cp105-preauth-handshake-idle-timeout-20261222/`.

Boundary: this is the idle-prefix case; CP106 exercises a slow-trickle prefix and CP107 exercises the encrypted supervisor-lease proof phase. AF_UNIX/QEMU TCG only; no TCP/native-hardware claim. ZH-015 remains PARTIAL.
