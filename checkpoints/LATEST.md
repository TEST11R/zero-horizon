# Zero-Horizon latest checkpoint — ZH-CP-080

**CP-075 through CP-079: VALIDATED for their recorded checkpoint scopes. CP-080: VALIDATED for production namespace-transition denial on AArch64 and x86_64 QEMU TCG (3/3 boots per architecture).** CP-076 adds a durable terminal Guardian-loss state to the recovery journal and broker. The focused journal and fsync-fault tests pass; three independent fresh AArch64 QEMU dual-loss boots each verify state=5, generation=1, sequence=4, emergency reaping, HALTED and key wipe. The production receive path watches both Guardian pidfds, rejects queued application data on dual loss, and invokes immediate broker-owned group revocation. Each run confirms the protected child is terminated, the broker reaches `state=HALTED`, and `key_held=0`.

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
