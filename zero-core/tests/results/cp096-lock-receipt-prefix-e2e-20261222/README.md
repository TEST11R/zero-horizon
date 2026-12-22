# CP096 — all incomplete authenticated LOCK receipt prefixes

**Result: PASS, 43/43 fresh AArch64 QEMU TCG broker/owner guest boots.**

Each guest creates a fresh production-test broker/owner session and sends the authenticated `LOCK` command. The broker produces the normally sealed 44-byte encrypted `OK state=GATED` frame but, under a test-only injector, transmits exactly one incomplete prefix of that frame. CP096 exercises every nonzero incomplete prefix length from 1 through 43 bytes.

For each prefix `N`, the guest log must independently prove:

- the selected prefix was exactly `N` bytes and the complete encrypted frame was 44 bytes;
- the broker passed the 18-owned-BPF-hook load and post-initialization listening readiness barrier before the owner began its handshake;
- the owner strict frame receiver rejected the incomplete authenticated receipt and cleared channel state;
- the broker logged receipt delivery failure and continued session/group revocation;
- owner session lease was revoked, the broker self-retired, durable state was `GATED`, and `key_held=0`;
- `ZH096_LOCK_RECEIPT_PREFIX_TEARDOWN_PASS` appeared only after successful broker exit.

The first 37 prefixes were run sequentially in one batch. That batch reached its host execution ceiling immediately after prefix 37, not because of a guest test failure. Prefixes 38–43 were completed in a separate range invocation. The combined acceptance scan independently rechecked all 43 logs and all required assertions before this evidence bundle was assembled. The initial, earlier concurrent attempt that exposed the readiness race is excluded from this bundle.

The runner now waits for both `BPF hooks loaded and pinned (18 links)` and the broker's post-initialization `profile=production seal=unsealed` listening line. Socket creation and identity-file creation alone are not treated as readiness. Static source-custody checks enforce this barrier and the 1..43 selector bounds.

## Relationship to earlier checkpoints

- CP084 exercises disconnect before any receipt is delivered (zero-byte/abandoned receipt case).
- CP085 exercises the real broker/owner teardown path at one 24/44-byte cut.
- CP088 exercises every incomplete prefix at the portable authenticated frame parser.
- CP096 extends the full broker/owner teardown proof to every nonzero incomplete prefix, 1..43 of 44 bytes.

## Scope limits

This is QEMU TCG guest evidence on the connected AArch64 host, using the explicitly test-only outer-runtime bypass and fault injector. It is not native KVM/Firecracker/jailer qualification, physical power-loss testing, host/provider-root anti-rollback, TPM-backed monotonic state, or independent kernel/BPF/LSM review. It does not close other socket backpressure, FIN/RST/half-close, multi-connection, reconnect/replay or crash-at-every-journal-boundary interleavings. ZH-015 and the overall product remain PARTIAL.

## Files

- `prefix-N.serial.log.gz`: normalized guest serial capture for prefix N (N=1..43).
- `prefix-N-input-sha256.txt`: runner input and output hashes for that guest.
- `initramfs-sha256.txt`: per-guest generated initramfs hashes; images themselves are not copied.
- `source-sha256.txt`: kernel, broker, owner, AppArmor parser, runner and static-checker hashes.
- `SHA256SUMS`: integrity manifest for this directory.
