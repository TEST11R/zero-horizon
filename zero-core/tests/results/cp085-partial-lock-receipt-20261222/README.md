# CP085 — partial encrypted LOCK receipt rejection

Date: 2026-12-22
Branch: `work/cp085-partial-lock-receipt-20261222`
Base: CP084 `3bae67f3b884015c8ff8c9551651ab27616e5cd7`

## Result

Validated in the real signed owner / production broker disposable Oracle Linux 7.0.0-1017 AArch64 QEMU TCG guest: **3/3 fresh partial-frame boots**.

In the dedicated test build, the broker normally seals the authenticated `OK state=GATED` response to an encrypted channel frame. CP085's test-only fault injector uses the normal channel sealer, obtains the full 44-byte frame and writes exactly 24 bytes (a valid 13-byte header plus a prefix of the ciphertext/tag), then destroys its own channel state and returns a send failure. This is not a fabricated plaintext reply and it does not alter the wire header or authentication tag; the frame is simply incomplete.

The owner sends LOCK after the real signed handshake/lease and same-session UNLOCK/PUT/GET flow, then invokes the regular strict `arcum_channel_socket_recv`. The receiver cannot obtain the full encrypted body/tag before the broker closes after teardown, so it returns failure and clears the channel. The owner test passes only when no complete authenticated response was accepted and the channel state was destroyed.

The broker must still revoke the owner-key lease, wipe the held data key, persist GATED, audit the partial receipt failure, revoke the owner session and protected group, complete self-retirement and exit successfully. Each run confirms 24/44 bytes, `state=GATED`, `key_held=0` and the 18-owned-link seal marker.

## Compatibility regressions

The expanded runner also passed one fresh boot each for:
- Default signed UNLOCK, same-channel PUT/GET and ordinary channel-close/HALTED/key-wipe.
- CP083 fully delivered GATED receipt followed by same-channel PUT/GET/UNLOCK/duplicate-LOCK denial.
- CP084 owner disconnect after sending LOCK but before the receipt attempt.

This ensures CP085's third mode did not replace the previous delivered-receipt or abandoned-receipt branches.

## Validation

- Partial encrypted GATED receipt: 3/3 fresh AArch64 QEMU TCG boots, 24/44 bytes per run.
- Normal mode: 1/1.
- Fully delivered receipt CP083: 1/1.
- Abandoned receipt CP084: 1/1.
- Production owner/broker test builds and source-custody checker through CP085: PASS.
- Full Zero build, Zero portable suite, native `zero-process-lifecycle` suite, exact 36-command BPF UAPI enum, shell/Python syntax and `git diff --check`: recorded in the CP085 tryout entry.

## Evidence

This directory contains seven compressed serial logs (three partial-frame plus four compatibility regressions), one source-input hash manifest per mode, this README and `SHA256SUMS`.

## Scope limits

This validates one deterministic partial-frame cut (24 bytes out of 44) in the GATED receipt. It does not qualify every cut point, send-buffer pressure, repeated short writes before injected failure, kernel delivery/acknowledgment ambiguity, FIN/RST/half-close combinations, peer loss during frame construction, queued/in-flight request ordering, replay/reconnect, process crashes at each journal boundary, real power loss, provider anti-rollback, native hardware/KVM/Firecracker/jailer or independent security review. ZH-015 and overall Zero Horizon release remain PARTIAL.
