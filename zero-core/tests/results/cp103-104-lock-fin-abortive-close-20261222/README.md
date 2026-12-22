# CP103 / CP104 — LOCK receipt FIN half-close and abortive AF_UNIX close

**Result: PASS — six fresh AArch64 QEMU TCG broker/owner guest boots.** CP103 FIN half-close passed 3/3; CP104 abortive close passed 3/3.

Both modes exercise the real signed owner handshake, encrypted LOCK command, production broker `serve_production()` LOCK path, GATED state/key wipe, owner-session revocation, group-reaper/self-retirement and broker exit. The two transport cases are isolated and run with a fresh recovery journal and no Guardian loss.

## CP103 — write-side FIN half-close

The owner sends the authenticated encrypted `LOCK`, then calls `shutdown(fd, SHUT_WR)` while deliberately keeping the read side open. It must still receive and exactly validate the final authenticated `OK state=GATED\n` frame. After consuming that frame, the owner does a raw one-byte `recv()` and requires EOF, proving the broker delivered exactly one final response and then closed the channel. In all three boots, the broker logged `LOCK GATED receipt delivered; channel closing`, revoked the owner session, persisted `state=GATED`, cleared `key_held=0`, completed group teardown, self-retired and exited successfully.

## CP104 — abortive close before receipt delivery

The owner sends the authenticated encrypted `LOCK`, then opens the broker's test-only receipt FIFO. The FIFO rendezvous means the broker has already accepted LOCK, revoked the owner-key lease, wiped the held data key and persisted `GATED`, and is waiting immediately before `reply_send()`. The owner sets `SO_LINGER` to `{l_onoff=1, l_linger=0}` and closes the AF_UNIX stream socket, then releases the broker gate. This is an abortive local AF_UNIX peer close/reset condition; it is not a TCP RST test.

In all three boots, the broker crossed the reset barrier and the final GATED send failed with `EPIPE` (`errno=32`). It then continued through the common teardown path: owner session lease revoked, protected group reaped, broker self-retired, `state=GATED`, and `key_held=0`; the guest required broker exit status zero.

## Matrix

| Scenario | Kernel / transport | Fresh guest boots | Required outcome |
|---|---|---:|---|
| CP103 | Oracle 7.0.0-1017 AArch64, AF_UNIX stream | 3/3 | FIN after LOCK; exact GATED receipt; EOF after receipt; clean revoke/retire |
| CP104 | Oracle 7.0.0-1017 AArch64, AF_UNIX stream with `SO_LINGER=0` | 3/3 | Abortive peer close before receipt; EPIPE observed; teardown still completes |

The six transcripts independently passed exact owner/broker markers, final `GATED` state, `key_held=0`, owner-session revocation, broker self-retirement, clean guest exit and no kernel panic/BUG/workqueue warning signature.

## Evidence

- `fin/`: three compressed CP103 serial logs and input/kernel/binary/initramfs hashes.
- `abortive-close/`: three compressed CP104 serial logs and input/kernel/binary/initramfs hashes.
- `source-sha256.txt`: tested kernel, broker/owner test binaries, broker/owner/channel sources, runner and source-custody checker.
- `regressions/`: final Zero Core full/portable log, native lifecycle clean test, exact BPF UAPI enum and source-custody checker output.
- `SHA256SUMS`: evidence integrity manifest.

## Scope boundary

This closes only the tested AF_UNIX FIN half-close and `SO_LINGER=0` abortive-close cases. It does not qualify TCP RST, arbitrary send-buffer backpressure, partial kernel writes/flush acknowledgements, peer disappearance during frame construction, multiple simultaneously authenticated connections, reconnect/replay races, crashes at every journal persistence boundary, native KVM/Firecracker/jailer, real power loss, provider-root anti-rollback or independent kernel/BPF/LSM review. ZH-015 and overall Zero Horizon remain PARTIAL.
