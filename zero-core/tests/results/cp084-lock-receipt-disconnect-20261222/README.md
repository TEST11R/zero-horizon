# CP084 — LOCK receipt abandoned before delivery

Date: 2026-12-22
Branch: `work/cp084-lock-receipt-disconnect-20261221`
Base: CP083 `689895ab00dd493b1060e24e275f3c216e9184f4`

## Result

Validated with the production broker and signed owner client in the disposable Oracle Linux 7.0.0-1017 AArch64 QEMU TCG guest: **3/3 fresh boots**.

CP084 adds a test-only FIFO barrier between the broker's LOCK state transition and the final GATED receipt attempt. The real signed owner client first completes authentication, owner lease authorization, UNLOCK and authenticated same-session PUT/GET. It then sends LOCK over the encrypted channel, opens the FIFO rendezvous (which proves the broker processed LOCK and is waiting immediately before `reply_send`), shuts down and closes the socket, and only then releases the barrier. This deterministically forces the broker to attempt the GATED receipt against a disconnected peer rather than relying on timing.

The broker has already revoked the owner-key lease, wiped the held data key and persisted GATED before waiting at the test barrier. Once released, the broker's receipt send fails. The code records the send failure and continues through the shared channel-close path: revoke the owner session lease, revoke the matching supervisor group, complete its reaper, self-retire and exit successfully. It must retain `state=GATED` and `key_held=0`. The guest requires the 18-owned-link seal marker and the expected receipt-failure, session-revocation and self-retirement audit lines.

## Default-mode regression

A separate fresh default-mode boot passed 1/1 after the runner change. It preserves the normal signed UNLOCK, same-channel PUT/GET, ordinary owner-channel close, HALTED state and key wipe. The FIFO and its broker wait are present only in the `ARCUM_TEST_HOOKS` disposable test binary and are activated only by the dedicated `E2E_LOCK_DROP_RECEIPT=1` mode.

## Validation

- AArch64 Oracle Linux 7.0.0-1017 QEMU TCG receipt-abandonment mode: 3/3 fresh boots.
- AArch64 QEMU TCG default UNLOCK/channel-close regression: 1/1 fresh boot.
- Production source-custody checker including CP081–CP084 checks: PASS.
- Full Zero build: PASS.
- Zero portable suite: PASS.
- Native `zero-process-lifecycle` suite: PASS.
- Exact BPF UAPI enum check: 36 distinct commands, PASS.
- Runner shell syntax, Python checker syntax and `git diff --check`: PASS.

## Evidence

This directory contains three compressed receipt-abandonment serial logs, one compressed normal-mode regression log, runner-generated binary/parser/kernel input hash manifests, this README and `SHA256SUMS`.

## Scope limits

This validates the tested case where the owner disconnects after sending LOCK but before receipt delivery. It does not establish behavior for every transport state (partial receipt write, FIN versus RST, peer disappearance during frame encoding/send, half-close directions), LOCK races before the command is authenticated/accepted, queued command ordering, replay/reconnect, process crashes at each journal boundary, real power loss, host/provider anti-rollback, native hardware/KVM/Firecracker/jailer or independent security review. ZH-015 and overall Zero Horizon release remain PARTIAL.
