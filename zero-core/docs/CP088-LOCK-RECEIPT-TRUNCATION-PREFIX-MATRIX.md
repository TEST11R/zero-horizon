# CP088 — LOCK receipt truncation-prefix matrix

## Contract

The owner must never accept an authenticated GATED receipt unless the complete frame header, ciphertext and authentication tag have arrived and the frame authenticates. Any EOF before the complete frame must fail closed, clear the receiver's channel state, and expose no plaintext.

## Implementation

The AF_UNIX transport regression seals the exact GATED receipt and verifies that its canonical test frame is 44 bytes. It then creates a fresh channel pair for every incomplete prefix from 0 through 43 bytes, sends only that prefix, half-closes the writer and requires arcum_channel_socket_recv() to fail with broker.initialized == 0 and written == 0.

## Acceptance

- 44/44 incomplete prefixes rejected.
- Receiver channel state cleared for all 44 cases.
- Full Zero Core build/portable regression suite passed.
- Native zero-process-lifecycle suite passed.
- Exact 36-command BPF UAPI enum source check passed.

Evidence: zero-core/tests/results/cp088-lock-receipt-prefix-matrix-20261222/.

## Boundary

CP088 is a portable transport-level test. It is not the full production broker/owner teardown path at each cut point. CP085 continues to provide the real signed owner/broker AArch64 QEMU 3/3 teardown proof for its 24/44-byte cut. QEMU x86 CP087 stale-pin coverage is also still unavailable in this checkout: the connected host is AArch64 and no x86 kernel image was present in its available build tree. Real reboot recovery, anti-rollback, host hardware, Firecracker/jailer, production Mini Horizon composition, canonical SSDB/Auth/AMF, Terminal V4 pilot, release operations and independent security review remain open.
