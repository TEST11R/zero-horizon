# CP086 — queued commands behind LOCK are never processed

Date: 2026-12-22
Branch: `work/cp086-lock-pipelined-command-close-20261222`
Base: CP085 `84f23a599a707d20644aaa36fb2b02c04815b48e`

## Result

Validated with the production signed owner / broker test guest on Oracle Linux 7.0.0-1017 AArch64 QEMU TCG: **3/3 fresh pipeline boots**.

After the real signed handshake, owner lease, UNLOCK and authenticated PUT/GET round-trip, the owner sends five complete encrypted request frames without reading any response:

1. LOCK
2. PUT `name=queued-after-lock`
3. GET `name=queued-after-lock`
4. UNLOCK
5. duplicate LOCK

A test-only FIFO barrier in the broker is reached only after it has received and handled LOCK, revoked the owner-key lease, wiped the held data key and persisted GATED, but before sending the GATED receipt. The owner opens the FIFO writer and releases the barrier only after all five encrypted frames have been sent. The broker audit therefore confirms that LOCK was accepted while the four follow-up frames were already queued in the socket receive path.

The owner then requires exactly one authenticated `OK state=GATED` response (the LOCK response). It immediately attempts a second strict channel receive and requires failure/EOF plus destruction of its channel state. Any second response is a test failure. The broker audits that the pipeline barrier was released, sends the sole GATED receipt, closes the channel, revokes the owner lease/group, self-retires and leaves `state=GATED`, `key_held=0`.

## Compatibility regressions

The expanded runner was also exercised one fresh boot each for:
- Default signed UNLOCK / PUT / GET / owner-channel-close / HALTED and key wipe.
- CP083 fully delivered GATED receipt followed by same-channel PUT/GET/UNLOCK/duplicate-LOCK denial.
- CP084 owner disconnect after sending LOCK but before the GATED receipt attempt.
- CP085 partial encrypted GATED frame (24 of 44 bytes), owner strict rejection and broker teardown.

All four regressions passed 1/1.

## Validation

- AArch64 QEMU TCG pipelined LOCK plus four queued commands: 3/3 fresh boots.
- Default / delivered / abandoned / partial-receipt compatibility modes: 1/1 each.
- Production source-custody checker including CP081–CP086 assertions: PASS.
- Full Zero build, Zero portable suite, native `zero-process-lifecycle` suite and exact 36-command BPF UAPI enum: recorded in the CP086 tryout entry.
- Shell/Python syntax, `git diff --check` and evidence SHA256SUMS: PASS.

## Evidence

Seven compressed serial logs (three pipeline runs and four compatibility runs), five runner-generated input hash manifests, this README and `SHA256SUMS` are in this directory.

## Scope limits

This demonstrates that the production broker command loop stops after LOCK even when four complete encrypted frames are queued behind it. It does not prove every partial-frame cut point, kernel receive queue capacity under arbitrary load, request ordering across separate connections, replay/reconnect, disconnect at all other protocol phases, process crash at each persistence boundary, real power loss, provider anti-rollback, native hardware/KVM/Firecracker/jailer or independent security review. ZH-015 and overall Zero Horizon release remain PARTIAL.
