# CP105 — idle incomplete pre-auth handshake timeout and listener recovery

**PASS: 3/3 fresh AArch64 Oracle 7.0.0-1017 QEMU TCG guest boots.**

The owner opens a real AF_UNIX broker connection, sends only the initial one-byte `A` magic prefix of the fixed 40-byte HELLO, and keeps the socket open for seven seconds. The broker now enforces one absolute five-second `CLOCK_MONOTONIC` deadline for the entire owner/broker handshake, so it rejects the idle prefix with `ETIMEDOUT` (`errno=110`) rather than allowing the per-read idle timeout to restart. The same owner process then opens a fresh connection, completes the signed owner/lease handshake, SESSION/UNLOCK, same-channel PUT/GET, and orderly close.

All three logs contain the exact one-byte prefix/stall markers, broker timeout audit `pre-auth owner handshake failed errno=110`, subsequent valid `owner lease accepted`, successful same-channel I/O, owner-session revocation, `state=HALTED` and `key_held=0`.

This is an idle-stall case. CP106 separately tests a slow-trickle peer. The five-second receive deadline is software-side AF_UNIX/QEMU TCG evidence, not a TCP or native-hardware qualification. Multiple simultaneous connections, send-side backpressure, reconnect/replay, physical power-loss and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.

Evidence: three compressed serial logs, per-run initramfs/input hashes and source hashes in this directory.

Final regression outputs are retained under `regressions/`: Zero Core full/portable, native lifecycle clean test, exact BPF UAPI enum and source-custody checker.
