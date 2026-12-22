# CP096 — full broker/owner LOCK receipt-prefix teardown matrix

- Date: 2026-12-22
- Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
- Status: VALIDATED for all 43 non-empty incomplete encrypted GATED receipt prefixes in the recorded AArch64 QEMU TCG broker/owner guest scope.

CP088 already tested parser rejection for the 44 possible incomplete prefixes, including zero bytes, but did not repeat the complete broker/owner teardown at every cut. CP085 supplied real broker/owner teardown evidence for one partial frame length (24/44 bytes). CP096 extends the production broker/owner test path to every nonzero incomplete prefix from 1 through 43 bytes of the 44-byte encrypted GATED receipt.

The broker's test-only hook seals the normal `OK state=GATED` response with the real channel sealer, transmits exactly the selected prefix, clears its channel state and returns a send failure. The signed owner client must reject the truncated frame and clear its channel. The broker must continue owner-session/group revocation, write GATED state, wipe its held key, self-retire and exit successfully.

The guest runner now treats a created socket or identity files as insufficient readiness. It waits for all 18 BPF hooks to be loaded and pinned and for the post-initialization `profile=production seal=unsealed` listening marker before starting the owner handshake. This closes the observed test-runner race in which the owner could connect during BPF initialization.

Acceptance:
- 43/43 fresh AArch64 QEMU TCG broker/owner guest boots passed, one for each prefix length 1..43.
- Every log confirms exact selected byte count and total frame length 44.
- Every log confirms broker post-BPF readiness before the owner starts.
- Every owner rejects the incomplete authenticated receipt and destroys channel state.
- Every broker records failed receipt delivery but continues session/group revocation.
- Every log confirms owner lease revocation, broker self-retirement, `state=GATED`, `key_held=0`, and `ZH096_LOCK_RECEIPT_PREFIX_TEARDOWN_PASS` after successful broker exit.
- A combined acceptance scan independently rechecked all 43 logs before evidence packaging.
- Static custody checker, shell syntax, Zero Core portable suite and Mini Horizon regression were also run in this batch.

Evidence: `zero-core/tests/results/cp096-lock-receipt-prefix-e2e-20261222/`.

Boundary: QEMU TCG, test-only fault injection and outer-runtime bypass. This does not prove socket backpressure/flush ambiguity, all FIN/RST/half-close variants, multiple-client/reconnect/replay behavior, real host reboot/power-loss, hardware anti-rollback, native KVM/Firecracker/jailer or independent kernel/BPF/LSM review. ZH-015 and overall Zero Horizon remain PARTIAL.
