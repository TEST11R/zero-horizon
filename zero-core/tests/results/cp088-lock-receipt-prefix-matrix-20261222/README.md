# CP088 — complete incomplete-prefix rejection matrix for LOCK receipt

Date: 2026-12-22
Branch: work/cp088-lock-receipt-truncation-prefix-matrix-20261222
Base: CP087, 3faf6e192884b5dd39f38b762d03f3bf864dbed8

## Scope

The exact encrypted GATED receipt is 44 bytes on the authenticated channel wire format: a 13-byte header, 15 bytes of ciphertext, and a 16-byte authentication tag. The portable AF_UNIX transport regression now exercises every incomplete prefix from zero bytes through 43 bytes. For each prefix it creates a fresh owner/broker channel pair, sends the prefix (or sends no bytes for zero), half-closes the writer, and requires the receiver to fail, clear its channel state, and report zero plaintext bytes.

## Validation

- make -C zero-core -j2 bin/arcum-channel-socket-test: PASS.
- zero-core/bin/arcum-channel-socket-test: PASS; reports all 44 incomplete prefixes rejected and channel state cleared.
- make -C zero-core -j2 all test-portable: PASS, including the new matrix.
- make -C integration/zero-process-lifecycle clean test: PASS (14 native lifecycle scenarios).
- Exact 36-command BPF UAPI enum check: PASS.
- Python checker compile, runner shell syntax, and git diff --check: PASS.

## Boundary

This validates strict transport rejection for all incomplete frame prefixes. It does NOT repeat the full signed owner/broker LOCK-and-reaper QEMU scenario at every cut point, prove short-write behavior under kernel/socket backpressure, settle flush/ack ambiguity, exercise FIN/RST/half-close variants, or qualify multiple connections, replay/reconnect, persistence crashes, real reboot, hardware, anti-rollback, or independent kernel/BPF/LSM review. CP085's real broker/owner teardown evidence remains for the 24/44-byte injected cut only. ZH-015 and overall Zero Horizon remain PARTIAL.
