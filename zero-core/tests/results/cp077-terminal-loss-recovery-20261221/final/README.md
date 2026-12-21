# CP-077 broker restart from terminal Guardian-loss journal

Date: 2026-12-21
Parent: CP-076 commit `8db04ab3aabcd41bc3903bc8b300e94de80c7b13`

## Result

**3/3 fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots passed.** The guest runner seeded a valid, CRC-checked recovery journal ending in `GUARDIAN_LOST=5`, generation 1, sequence 4. On each boot, the production broker:

1. Read the terminal record and logged `interrupted recovery state=5 generation=1; fresh owner proof required for generation=2`.
2. Authenticated the owner and completed the normal owner auth/unlock and same-channel PUT/GET path.
3. Closed interrupted generation 1 only after owner proof.
4. Prepared and armed generation 2, then fsync/readback verified `ARMED generation=2 sequence=8`.
5. Reached `state=HALTED`, `key_held=0`, and emitted `ZH038_OWNER_BROKER_RECOVERY_E2E_PASS` after normal channel close.

Every individual serial log was checked for all required markers. Raw and gzip logs, exact input hashes and SHA256SUMS are retained here.

## Scope boundary

This is broker-startup recovery from a valid persisted terminal journal record. It is not an in-place Guardian restart or mutation of frozen BPF identity maps/links in the lost generation. It does not qualify hostile-provider-root anti-rollback, physical power loss, native hardware/KVM/Firecracker/jailer, x86, or production release. The guest uses the test-only outer-runtime bypass and QEMU TCG.
