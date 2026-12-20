CP-055 final-source AArch64 QEMU TCG evidence, 2026-12-20.
These are the final-source rerun logs after key-wipe ordering hardening.

- bpf-input-sha256.txt: runner's exact input hashes for full-seal-init, arm-success and lease-expiry.
- broker-input-sha256.txt: runner's exact input hashes for signed broker-owner LOCK E2E.
- bpf-full-seal-init-run-*.serial.log.gz: 3/3.
- bpf-arm-success-run-*.serial.log.gz: 3/3.
- bpf-lease-expiry-run-*.serial.log.gz: 3/3; automatic group teardown plus waitpid.
- broker-run-*.serial.log.gz: 3/3; same-channel LOCK denial, owner session revoke, group-revoke audit and broker self-retirement after key wipe.

The broker-owner test uses the CP-047 test-only outer nested-KVM/Firecracker/jailer capability bypass. It does not prove normal production outer-runtime or host-root confidentiality.

The task iterator scans all visible tasks twice (O(total tasks), not bounded by group size). There is no in-flight task_alloc drain barrier; a fork that passed ACTIVE before revocation can race the kill pass. Generic descendant wait/reap and task_free/exit/PID/TID/namespace/high-fan-in qualification remain open. SIGKILL acceptance is proven; generic production reaping is not. QEMU TCG is not native hardware, physical power-loss, provider anti-rollback, host attestation or independent kernel/BPF review.
