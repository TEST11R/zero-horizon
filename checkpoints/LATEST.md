# Zero-Horizon latest checkpoint — ZH-CP-089
**CP-089: VALIDATED for local recovery-journal generation serialization.** Five rounds of 16 concurrent process starts (80 attempts) each produced exactly one generation-2 PREPARING record; the other 75 attempts returned the expected EINVAL transition conflict. Full Zero Core portable tests, native lifecycle tests and BPF enum check passed. This does not provide host-root-resistant anti-rollback or real reboot/power-loss qualification; ZH-015 remains PARTIAL. Evidence: [CP-089](../zero-core/tests/results/cp089-recovery-generation-concurrency-20261222/README.md).

**CP-088: VALIDATED for the portable authenticated AF_UNIX transport prefix matrix.** The exact 44-byte GATED receipt is now tested at every incomplete prefix from 0 through 43 bytes. All 44 cases fail closed, clear receiver channel state and return zero plaintext bytes. Full Zero Core build/portable tests, native lifecycle tests, exact 36-command BPF enum check and Mini Horizon full CI passed. This does not qualify full broker teardown at every cut, kernel/socket backpressure, real reboot, production runtime integration or the overall release; ZH-015 remains PARTIAL. Evidence: [CP-088](../zero-core/tests/results/cp088-lock-receipt-prefix-matrix-20261222/README.md).

**CP-075 through CP-086: VALIDATED for their recorded scopes. CP-087: VALIDATED for refusal of a pre-existing BPF pin namespace on AArch64 QEMU TCG (3/3 fresh boots).** The production seal initializer now claims /sys/fs/bpf/arcum exclusively before BTF loading or BPF object creation. A real stale pinned map survives rejection with its original value intact, and an empty pre-existing namespace is rejected too. Full Zero build/portable tests, native process-lifecycle tests and the exact 36-command BPF UAPI enum check pass. This does not qualify real reboot reconstruction, provider anti-rollback or the overall Zero Horizon release; ZH-015 remains PARTIAL.
**CP-075 through CP-085: VALIDATED for their recorded checkpoint scopes. CP-086: VALIDATED for queued commands behind LOCK on AArch64 QEMU TCG (3/3 fresh boots); default, delivered, abandoned and partial-receipt compatibility runs 1/1 each.** CP-076 adds a durable terminal Guardian-loss state to the recovery journal and broker. The focused journal and fsync-fault tests pass; three independent fresh AArch64 QEMU dual-loss boots each verify state=5, generation=1, sequence=4, emergency reaping, HALTED and key wipe. The production receive path watches both Guardian pidfds, rejects queued application data on dual loss, and invokes immediate broker-owned group revocation. Each run confirms the protected child is terminated, the broker reaches `state=HALTED`, and `key_held=0`.

CP-078 additionally verifies eight selected clone3 namespace-creation flags are denied by task_alloc (3/3 guest boots); see [CP-078 evidence](../integration/zero-process-lifecycle/kernel-probe/results/cp078-namespace-clone3-20261221/README.md). CP-077 additionally proves 3/3 broker startups from a persisted GUARDIAN_LOST generation: fresh owner proof closes generation 1 and arms generation 2 at journal sequence 8. See [CP-077 guest evidence](../zero-core/tests/results/cp077-terminal-loss-recovery-20261221/final/README.md).

The CP-075 focused Guardian watchdog test passed 3/3 fresh QEMU boots. The complete portable suite and CP-075/076 source-custody checks passed. This closes CP-075's automatic teardown gap, but not the wider Zero Horizon release: post-ARM Guardian recovery/re-enrollment, durable Guardian/map/link reconstruction, hardware/provider anti-rollback, native KVM/Firecracker/jailer and x86 qualification, independent kernel/BPF/LSM review, and Zero/Horizon/SSDB/Auth/AMF/Terminal integration remain open.

See [ZH-CP-077 history](history/ZH-CP-077-2026-12-21.md), [ZH-CP-076 history](history/ZH-CP-076-2026-12-21.md), [CP-076 guest evidence](../zero-core/tests/results/cp076-guardian-loss-journal-20261221/final/README.md), and [ZH-CP-075 history](history/ZH-CP-075-2026-12-21.md) and [CP-075 evidence](../zero-core/tests/results/cp075-dual-guardian-broker-fallback-20261221/final/README.md).


## ZH-CP-079 — pairwise clone3 namespace denial matrix — 2026-12-21

- Added seven pairwise namespace combinations to the disposable TASK_STORAGE task_alloc probe: CLONE_NEWUSER combined with CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWPID, CLONE_NEWNET and CLONE_NEWTIME.
- Strict static probe compile and exact 36-command BPF UAPI enum source check passed.
- Three independent fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots passed all seven pairwise EPERM assertions, all eight CP-078 individual namespace flag assertions, and the previous probe regression matrix.
- Exact raw/compressed guest serial captures, per-run input hashes and SHA256SUMS: integration/zero-process-lifecycle/kernel-probe/results/cp079-namespace-clone3-pairs-20261221/.
- Limits: disposable prototype only. No unshare/setns, complete clone flag space, production loader/policy, native hardware/KVM/Firecracker/jailer, provider-root anti-rollback or independent kernel/BPF review.
- Verdict: VALIDATED for the stated pairwise clone3 denial experiment; ZH-015 remains PARTIAL.


## ZH-CP-080 — production namespace-transition denial — 2026-12-21

- Production seccomp filters on AArch64 and x86_64 now return EPERM for unshare(2) and setns(2), both in the arming owner and Guardian self-installation path, and in pre-existing tasks receiving the injected blindfold.
- The production BPF LSM task_alloc hook checks its second argument (clone_flags) before ordinary supervisor admission/quota processing and rejects the namespace mask: CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET and CLONE_NEWTIME.
- Guardian-backed guest acceptance additionally proves legacy clone(CLONE_NEWNS), all eight individual clone3 namespace flags and seven CLONE_NEWUSER pairings return EPERM from an enrolled supervisor with spawn quota remaining. An ordinary fork succeeds afterwards as a positive control.
- Fresh guest matrix: AArch64 Oracle 7.0.0-1017 QEMU TCG PASS 3/3; x86_64 Ubuntu 6.17.0-42 QEMU TCG PASS 3/3. Every run passed the owner, Guardian and injected-task seccomp assertions, CP080 clone-flag assertions, and CP071/CP072 Guardian/BPF FD custody checks.
- Native AArch64 and x86_64 guest builds, BPF source-custody check, Zero portable suite and native zero-process-lifecycle suite passed.
- Evidence and SHA256SUMS: zero-core/tests/results/cp080-namespace-transition-denial-20261221/.
- Limits: QEMU TCG only. Native hardware/KVM/Firecracker/jailer, hostile outer-host/provider-root, hypervisor/kernel exploit, reboot/power-loss anti-rollback, attestation, broad distro/kernel coverage and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.
- Verdict: VALIDATED for the stated production namespace-transition denial guest scope; not full Zero production release qualification.


## ZH-CP-081 — exact task-free inventory retirement — 2026-12-21

**Status: VALIDATED for the recorded AArch64 and x86_64 QEMU TCG guest scope.** CP-081 removes the production task_free path's dependency on TASK_STORAGE being readable at final task release. Successful sched_process_fork publication now records an independent exact (task_struct.pid, task_struct.start_time) to inventory-slot identity in a bounded BPF hash map before releasing the in-flight admission count. The map is pinned and frozen against userspace mutation before ARM. At task_free, the hook resolves that identity, revalidates PID/role/start_time against the fixed inventory slot, preserves in-flight/test-held reaper progress, resets reaper progress before clearing the inventory record, and deletes the exact identity entry. Failed-fork completion continues to consume the pending ticket exactly once. Any publication or cleanup failure leaves the affected admission/slot fail-closed.

The Guardian-backed test proved retirement of 33 exited tasks (one CLONE_THREAD pthread TID, 16 sequential children, 16 high-fan-in children), preservation of a simultaneously live sibling, zero remaining admission reservations, and continued operation of the bounded reaper for the supervisor and active workload. Fresh guest matrix: AArch64 Oracle Linux 7.0.0-1017 QEMU TCG PASS 3/3; x86_64 Ubuntu 6.17.0-42 QEMU TCG PASS 3/3. The portable Zero suite, native zero-process-lifecycle suite, production BPF source-custody checks and exact 36-command enum check passed. Six compressed serial logs, input hashes and SHA256SUMS: zero-core/tests/results/cp081-task-free-exit-lifecycle-20261221/.

**Boundary:** this closes the tested successful-workload task-free inventory-retirement slice, not all task lifecycle races. Reaper progress states INFLIGHT and test-held are deliberately preserved; supervisor slot retirement is managed separately. Real reboot reconstruction, in-place Guardian restart, anti-rollback, physical power-loss, measured attestation, native hardware/KVM/Firecracker/jailer, hostile provider-root containment, broad kernel/distro coverage and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.


## ZH-CP-082 — exact supervisor inventory retirement — 2026-12-21

**Status: VALIDATED for the recorded AArch64 and x86_64 QEMU TCG guest scope.** CP-082 adds an owned sched_process_exit publisher that uses a verifier-trusted current task pointer and the still-attached TASK_STORAGE record to authorize each exact group, generation, policy, supervisor role, lifecycle and distinct reserved supervisor inventory slot. It reads the task PID/start_time, revalidates that the fixed slot still belongs to that supervisor, changes the inventory record to the exact identity, and publishes the (PID,start_time)-to-slot index. The final task_free hook now retires both workload and supervisor inventory roles after exact PID/role/start_time validation, while preserving in-flight/test-held reaper progress. The exit publisher is retained in the owned-link set; the production owned-link count is 18.

The Guardian-backed guest verifies two independently enrolled supervisors occupy distinct upper-half inventory slots, repeats the CP-081 workload-exit stress, verifies exactly one identity-hash entry remains while the active sibling is alive, then runs the normal bounded group reaper with three matches/signals and waits for both supervisors and the sibling. Final task_free must remove both supervisor inventory records, the workload record and the remaining identity-hash entry. Fresh guest matrix: AArch64 Oracle Linux 7.0.0-1017 QEMU TCG PASS 3/3; x86_64 Ubuntu 6.17.0-42 QEMU TCG PASS 3/3. Evidence, six compressed serial logs, source input hashes and SHA256SUMS: zero-core/tests/results/cp082-supervisor-slot-retirement-20261221/.

**Boundary:** this closes the tested pre-existing supervisor leader exit/final-free retirement slice. It does not qualify every task-exit/reaper interleaving, in-place post-ARM Guardian restart/re-enrollment, durable BPF map/link reconstruction across real host reboot, provider/hardware anti-rollback, physical power-loss, measured attestation, native hardware/KVM/Firecracker/jailer, hostile hypervisor/provider-root resistance or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.


## ZH-CP-083 — authenticated LOCK final-channel negative matrix — 2026-12-21

**Status: VALIDATED for the recorded production broker/owner AArch64 QEMU TCG guest scope.** The signed owner client now proves that LOCK's authenticated OK state=GATED receipt is the final frame on the channel. It then separately attempts same-channel PUT, GET, another UNLOCK and duplicate LOCK; each transport exchange must fail without receiving any response. A response of any kind, including ERR locked, fails the test. The guest emits ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS only after all four probes have been rejected.

The production broker revokes the held data-key lease, wipes the key, writes GATED, sends the final receipt, closes/revokes the owner session, revokes the supervisor group and self-retires. Each successful LOCK run verifies state=GATED, key_held=0 and the broker process exits successfully. Fresh guest matrix: Oracle Linux 7.0.0-1017 AArch64 QEMU TCG PASS 3/3. A separate normal-mode AArch64 guest boot passed 1/1, preserving ordinary signed UNLOCK, same-channel PUT/GET, owner-channel close, HALTED and key wipe. Full Zero build, portable suite, native process-lifecycle tests, CP081–CP083 source-custody checks, exact 36-command BPF enum, syntax checks and evidence SHA256SUMS passed. Evidence: zero-core/tests/results/cp083-lock-channel-negative-matrix-20261221/.

**Boundary:** this closes only the tested post-receipt same-channel command set. LOCK-before-receipt races, a lost/partial GATED receipt or flush ambiguity, disconnect at each phase, in-flight/queued request ordering, replay, repeated reconnect and crash interleavings remain open. Native hardware/KVM/Firecracker/jailer, real reboot reconstruction, host/provider anti-rollback and independent kernel/BPF/LSM review remain open. ZH-015 and overall Zero Horizon release remain PARTIAL.


## ZH-CP-084 — LOCK receipt-abandonment teardown — 2026-12-22

**Status: VALIDATED for the recorded production broker/owner AArch64 QEMU TCG guest scope.** A disposable-only FIFO barrier forces a deterministic disconnect before the broker attempts to send LOCK's final GATED receipt. The owner performs the real signed handshake and owner lease, unlocks and completes same-session PUT/GET, sends LOCK over the authenticated channel, opens the FIFO rendezvous only after the broker has entered its post-GATED/pre-receipt barrier, shuts down and closes the socket, then releases the barrier. The broker has already revoked the owner-key lease, wiped the held key and persisted GATED. Its GATED receipt send fails against the disconnected peer and is explicitly audited; the broker nevertheless proceeds through common session revocation and group teardown, self-retires and exits successfully. Each guest run verifies state=GATED, key_held=0, the 18-owned-link seal marker, owner-session revocation, receipt-delivery failure and broker self-retirement.

Fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG receipt-abandonment matrix: PASS 3/3. A separate default-mode AArch64 guest boot passed 1/1 and retained ordinary signed UNLOCK, same-channel PUT/GET, normal channel-close revocation, HALTED and key wipe. The full Zero build, Zero portable suite, native zero-process-lifecycle suite, production source-custody checks through CP084, exact 36-command BPF UAPI enum, shell/Python syntax and evidence SHA256SUMS passed. Evidence: zero-core/tests/results/cp084-lock-receipt-disconnect-20261222/.

**Boundary:** this closes the tested send-LOCK/peer-disconnect-before-receipt branch only. Partial GATED frame writes, transport flush ambiguity, FIN/RST/half-close variants, peer loss during frame construction/send, LOCK-before-acceptance races, queued/in-flight command ordering, replay/reconnect, process crashes, power loss, provider anti-rollback, native hardware/KVM/Firecracker/jailer and independent kernel/BPF/LSM review remain open. ZH-015 and overall Zero Horizon release remain PARTIAL.


## ZH-CP-085 — partial encrypted LOCK receipt rejection — 2026-12-22

**Status: VALIDATED for the recorded production broker/owner AArch64 QEMU TCG guest scope.** In the disposable ARCUM_TEST_HOOKS broker, the GATED receipt fault hook calls the normal encrypted channel sealer, transmits exactly 24 bytes out of the 44-byte frame, clears its local channel state and returns a send failure. The owner uses the normal strict authenticated-frame receiver and must reject the truncated frame and destroy the channel. No complete GATED response may be accepted.

The broker has already revoked the data-key lease, wiped the held key and persisted GATED. After its partial-frame send fails, it must continue common owner-session revocation, protected-group reaping and broker self-retirement, exiting successfully with state=GATED and key_held=0. Each run also verifies the exact partial byte count and 18-owned-link seal marker.

Fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG partial-frame matrix: PASS 3/3. Expanded runner regressions pass 1/1 each for default signed UNLOCK/PUT/GET/channel-close, CP083 fully delivered GATED receipt followed by same-channel denial, and CP084 owner disconnect before the receipt attempt. Full Zero build, portable suite, native lifecycle suite, source-custody checks through CP085, exact 36-command BPF UAPI enum and evidence SHA256SUMS passed. Evidence: zero-core/tests/results/cp085-partial-lock-receipt-20261222/.

**Boundary:** this proves one deterministic partial encrypted-frame cut point only. Other cut points, kernel short-write/queue pressure, transport flush/ack ambiguity, FIN/RST/half-close, LOCK-before-acceptance, queued/in-flight ordering, replay/reconnect, process crashes at every persistence boundary, physical power loss, host/provider anti-rollback, native hardware/KVM/Firecracker/jailer and independent kernel/BPF/LSM review remain open. ZH-015 and overall Zero Horizon release remain PARTIAL.


## ZH-CP-086 — pipelined post-LOCK command closure — 2026-12-22

**Status: VALIDATED for the recorded production broker/owner AArch64 QEMU TCG guest scope.** After the real signed handshake, owner lease, UNLOCK and same-session PUT/GET, the owner sends five complete encrypted frames without waiting for a response: LOCK, PUT, GET, UNLOCK and duplicate LOCK. The broker receives and handles LOCK, revokes its data-key lease, wipes the held key and writes GATED, then waits at a disposable-only FIFO barrier before its final GATED receipt. The owner releases that barrier after all five frames have been sent, so the four follow-up commands are already queued behind LOCK.

The owner then must receive exactly one authenticated OK state=GATED frame and a second strict receive must fail/EOF while destroying channel state. Any extra response for a queued request fails the guest. The broker logs the queued frames remained unread, sends the sole GATED receipt, closes the command channel, revokes the owner session/group and self-retires with state=GATED and key_held=0.

Fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG pipeline matrix: PASS 3/3. Expanded runner compatibility regressions pass 1/1 each for default signed UNLOCK/close, CP083 delivered receipt, CP084 abandoned receipt and CP085 partial receipt. Full Zero build, portable suite, native lifecycle suite, source-custody checks through CP086, exact 36-command BPF UAPI enum and evidence SHA256SUMS passed. Evidence: zero-core/tests/results/cp086-lock-pipelined-command-close-20261222/.

**Boundary:** this proves the tested single-channel pipeline ordering only. Concurrent clients, cross-connection sequencing, arbitrary receive-queue pressure, other partial-frame cut points, transport flush/ack ambiguity, FIN/RST/half-close, LOCK-before-acceptance, replay/reconnect, process crashes, power loss, provider anti-rollback, native hardware/KVM/Firecracker/jailer and independent kernel/BPF/LSM review remain open. ZH-015 and overall Zero Horizon release remain PARTIAL.


## ZH-CP-087 — stale BPF pin namespace recovery denial — 2026-12-22

- Production arcum_seal_init() claims the bpffs namespace exclusively before BTF loading or BPF object creation. Existing directories, pins, symlinks and concurrent initialization attempts fail closed with EEXIST; no old object is adopted or removed.
- Disposable QEMU guest uses a dedicated kernel command-line token, root identity and PID-1 parent guard.
- Three fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG boots passed. Each creates a real seeded BPF map pin under the stale namespace, observes initialization denial, reopens the pin and verifies the map value is unchanged, then confirms an empty existing namespace is also denied.
- make -j2 all test-portable, native zero-process-lifecycle tests, source-custody checker, exact 36-command BPF UAPI enum and runner/Python syntax checks passed.
- Evidence and SHA256SUMS: ../zero-core/tests/results/cp087-stale-bpf-pin-recovery-20261222/.
- Limits: no real reboot reconstruction, persistent bpffs, BPF map/link restoration, Guardian restart, provider anti-rollback, physical power-loss, native hardware/KVM/Firecracker/jailer, x86-64 CP087 guest or independent kernel/BPF/LSM review.
- Verdict: VALIDATED for this stale-namespace refusal slice only. ZH-015 and overall Zero Horizon remain PARTIAL.

See [ZH-CP-087 history](history/ZH-CP-087-2026-12-22.md), [CP-087 implementation contract](../zero-core/docs/CP087-STALE-BPF-PIN-RECOVERY-DENIAL.md), and [CP-087 guest evidence](../zero-core/tests/results/cp087-stale-bpf-pin-recovery-20261222/README.md).
