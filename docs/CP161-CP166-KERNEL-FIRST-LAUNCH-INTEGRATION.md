# CP161–CP166 — kernel-first admission and dedicated supervisor integration

Date: 2026-12-23/24
Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
Scope: Zero Core owner thread, dedicated supervisor bootstrap, and the downstream lifecycle/RPC integration seam.

## Summary

CP161–CP166 convert the earlier standalone pidfd verifier and measured-exec prototype into a tested kernel-first supervisor bootstrap. The owner-signed FS-verity manifest is enrolled before task admission; the broker stages a separate PID/TID supervisor; the remote owner signs a lease for that exact subject; the broker registers Guardians and arms Zero; and only then does the stub transfer the measured executable FD and owner-RPC endpoint to the secret-free supervisor.

The supervisor inherits enforcing AppArmor and Landlock domains, receives no broker secret mappings or BPF map descriptors, and verifies its own lease through the original seal-owner thread. On owner LOCK, the kernel-backed reaper kills and reaps the separate supervisor. This was exercised in a disposable AArch64 QEMU production-broker fixture.

## Checkpoint changes

### CP161 — kernel-first lifecycle and pidfd creation

- Kernel-admitted lifecycle launches now use `clone3(CLONE_PIDFD)` to receive the child pidfd atomically. They do not fall back to `pidfd_open()`, because Zero deliberately blindfolds that syscall after ARM.
- The supervisor lease is revalidated immediately before each fork.
- The child must return a live pidfd and pass the workload-record callback before it is admitted to the userspace group. Failure kills and reaps the child before group admission or application release.
- Negative tests cover rejection of unverified supervisor/workload records.

### CP162 — owner-only supervisor pidfd verifier

- Added `arcum_seal_verify_supervisor_pidfd()` and a stable supervisor receipt.
- The verifier is restricted to the original seal-owner thread. It performs read-only validation of retained pidfd identity, TASK_STORAGE supervisor role, group/generation/policy, exact lease cookie/proof binding, lease expiry, inventory slot, spawn budget and liveness, then re-reads identity-bearing maps before returning.
- The BPF guest covers valid supervisor proof, stale generation and wrong proof rejection.

### CP163 — bounded owner-thread pidfd RPC

- Added a versioned `SOCK_SEQPACKET` protocol with exactly one pidfd transferred by `SCM_RIGHTS`.
- Requests bind the sequence, generation, policy, lease proof, target PID and workload identity. Stale sessions, malformed descriptor control messages, wrong image digests and replayed sequence numbers are rejected.
- Added a Guardian-aware encrypted receive variant that services owner-control packets synchronously on the original owner thread while preserving Guardian-first handling and the existing absolute network-frame deadline. The legacy receive API keeps control service disabled.
- The channel test proves the owner callback is serviced and encrypted receive resumes.

### CP164 — frozen measured-executable identity lookup

- Added `arcum_seal_verify_measured_exec_identity()`, an owner-thread-only, read-only check against the frozen FS-verity allow map and the retained owner-enrolled executable FD.
- It rejects a wrong digest, wrong size and unregistered inode, and rechecks the allow-map snapshot before success.
- The measured-exec guest includes an exec-separated Guardian fixture. Disposable QEMU runs verify both the identity check and Guardian cleanup after owner exit.

### CP165 — Zero Core owner adapter

- Added `admission_owner.c/.h` to bind the generic RPC callbacks to the real Zero Core supervisor/workload pidfd verifiers and the frozen measured-exec allow map.
- The adapter rejects a forged measured digest and a supervisor pidfd presented as a workload.
- The measured-exec guest exercises this adapter with real BPF TASK_STORAGE/inventory records. Post-ARM workload creation uses `clone3(CLONE_PIDFD)`, not the blocked pidfd-open syscall.

### CP166 — designated lease and dedicated supervisor bootstrap

- Added `arcum_handshake_broker_lease_subject()`; the existing current-process lease API remains unchanged. The remote owner signs the exact designated local PID/TID and generation.
- The broker stages and protects a separate supervisor before ARM, then activates it only after the owner-signed lease, Guardian setup and BPF ARM succeed.
- The stub drops inherited broker secret mappings, receives only its bootstrap channel, and transitions to the exact enforcing `arcum-broker` AppArmor profile before ARM. It installs Landlock before the syscall blindfold is active. The measured worker inherits both restrictions across `execveat(AT_EMPTY_PATH)`.
- The owner transfers only the already-enrolled, read-only measured image FD, the private RPC endpoint and the supervisor pidfd. It does not transfer BPF map FDs or broker secrets.
- The supervisor verifies the lease through the owner RPC and retains its kernel-admitted group object for its lifetime.
- Owner-authenticated LOCK wipes the broker-held data key, gates the channel, and the protected-task reaper signals/reaps the separate supervisor. The new acceptance check is `matched=1 signaled=1 failed=0 self=0`, not the previous broker-self-retirement expectation.

## Verification evidence

The validation work exercised the following paths:

- Lifecycle/RPC strict suite: 21 lifecycle scenarios plus the RPC cases, with ten repeat runs previously passing (10/10). A fresh standalone strict run also passed all lifecycle and RPC tests.
- CP161 and CP163 lifecycle/RPC sources: GCC `-fanalyzer` clean and strict `-Werror` object builds passed.
- CP162/CP164/CP165: disposable AArch64 QEMU guest runs exercised the supervisor pidfd verifier, frozen FS-verity identity lookup, real BPF owner adapter, post-ARM clone3 pidfd path, tamper rejection and Guardian reaping.
- Broker build matrix: broker, broker-test, channel-socket test, supervisor-lease test, BPF command-policy guest, measured-exec guest and exec-verity target all built.
- Channel multiplex and designated separate-PID signed-lease tests passed.
- GCC `-fanalyzer` reported zero diagnostics for broker, seal, secure handshake and owner adapter in the completed analyzer run; strict `-Werror` compilation passed for the broker/owner/channel and lifecycle/RPC objects.
- Production-broker QEMU acceptance passed three runs before the last AppArmor tightening; a subsequent QEMU run after the pre-ARM AppArmor transition and explicit Landlock inheritance marker also passed. The final stricter three-run repeat passed (3/3); every run contains the pre-ARM AppArmor+Landlock inheritance marker, owner-RPC verification, authenticated LOCK and separate-supervisor Guardian reaping. Compressed serial logs and input hashes are stored in the CP166 result bundle.
- The production fixture owner-signs two FS-verity entries (workload plus supervisor), completes authenticated PUT/GET/LOCK, verifies same-channel denial after LOCK, checks data-key wipe and confirms the Guardian reaper killed the separate supervisor.
- These are disposable AArch64 QEMU guests. They are not native KVM/Firecracker/jailer or hardware qualification.

The linker still emits glibc's warning about `dlopen` in a statically linked build. The measured supervisor's tested path is self-contained and does not invoke a dynamic loader after ARM, but the warning remains recorded rather than suppressed.

## Explicit remaining integration work

This checkpoint does **not** complete Zero Horizon or the first application pilot.

1. The supervisor now retains a kernel-admitted group, but the production SPAWN/STOP/QUERY request API and the actual measured workload dispatch path are not yet implemented end to end. The next software step is a bounded supervisor command protocol that validates signed app-manifest entries, spawns measured workloads through the retained group, waits for owner-thread pidfd verification and only then releases the app gate.
2. Mini Horizon V2/provider registrations, Arcum Auth authorization, AMF/ANP routing and Terminal V4's first-customer pilot still need live service integration and acceptance.
3. The AppArmor `ix` rule is tied to the deployed measured supervisor executable path. Packaging/deployment must install the exact rule for each canonical executable path and re-run the enforcement check.
4. Native KVM and Firecracker/jailer qualification, TPM-backed anti-rollback, physical power-loss and provider-snapshot rollback tests remain open.
5. Independent review of the kernel LSM/BPF/Guardian, host-root threat model and secret-memory/lease design remains open.
6. Signed OS/app packages, installer, enrollment, upgrade/rollback, backup/restore, production telemetry and release operations remain open.

**Project status remains PARTIAL.** No production deployment or GitHub push is implied by this checkpoint.
