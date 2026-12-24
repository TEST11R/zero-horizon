# CP159 — read-only pidfd verification of kernel-created workload records

Date: 2026-12-23
Status: IMPLEMENTED; disposable guest verification recorded separately
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Scope: Zero Core seal API and the BPF command-policy guest test

## Change

Adds `arcum_seal_verify_workload_pidfd()` and the stable
`arcum_seal_workload_receipt` public result structure.

The verifier is owner-thread-only. It requires the task-allocation,
task-free and successful-fork publication hooks to be attached, checks the
expected local session generation and policy, and accepts the valid
pre-ARM (authorized supervisor has begun spawning) and post-ARM seal states.

It uses the supplied pidfd itself as the TASK_STORAGE key. It does not
translate the descriptor to a numeric PID and reopen by number, and it does
not call `arcum_seal_add_pidfd()`. It never writes, seeds, repairs or deletes
TASK_STORAGE, the PID map, inventory, the (PID,start_time) identity index or
the group budget.

The read-only validation requires:

1. live pidfd and stable PID identity before and after validation;
2. TASK_STORAGE role WORKLOAD, lifecycle ACTIVE, current group ID,
   expected generation and policy, zero spawn permit, nonzero lease cookie
   and future lease expiry;
3. valid workload inventory slot in the workload partition;
4. matching group-budget generation and policy;
5. inventory PID and WORKLOAD role matching the pidfd target;
6. nonzero kernel `task_struct.start_time` from the inventory record;
7. exact `(PID, task_struct.start_time) -> slot` identity-map match; and
8. a second read-only snapshot of TASK_STORAGE, inventory, identity index
   and group budget immediately before returning, to reject concurrent
   revoke/retirement or a changed identity record.

The verifier returns a copied receipt containing the group, generation,
policy, PID, kernel start-time identity, inventory slot and lease deadline.
The caller remains responsible for holding and supervising the pidfd.

## Guest regression

The CP159 regression is included in
`guardian_primary_crash_failover_guest_test`, immediately after the
kernel-created workload is observed. It verifies:

- valid kernel-created WORKLOAD record returns a matching receipt;
- child with no TASK_STORAGE record is rejected with ENOENT;
- a dead pidfd is rejected with ESRCH and is not redirected through PID reuse;
- stale generation is rejected with ESTALE;
- wrong expected policy is rejected with EKEYREJECTED;
- supervisor-role pidfd is rejected with EACCES; and
- the workload inventory and identity-index cardinality remain unchanged
  across the verifier calls.

The same verifier is exercised in the Guardian primary-crash failover,
partial-progress and in-flight-progress guest variants. This checks that
read-only lookup continues to work alongside the real reaper/failover paths.

## Verification scope

Build:
- `make bin/arcum-bpf-command-policy-guest`: PASS.
- strict `-Werror` object compile of `src/seal.c`: PASS.
- GCC `-fanalyzer` on `src/seal.c`: no diagnostics.

Disposable guest:
- kernel: copied Ubuntu 7.0.0-1017-oracle AArch64 image;
- runner: separate QEMU AArch64 guest, not host-kernel BPF attachment;
- modes: guardian-primary-crash-failover,
  guardian-primary-crash-partial-progress and
  guardian-primary-crash-inflight-progress;
- one run per mode; every CP159 marker and each existing mode-success
  marker must be present for the run to qualify.

Evidence:
`zero-core/tests/results/cp159-workload-record-verifier-20261223/`.

## CP161–CP166 — production-sequencing bridge validated in disposable QEMU

The sequencing gap identified in CP159 is now closed for the broker-to-
dedicated-supervisor boundary:

1. the owner-signed FS-verity manifest is enrolled before task admission;
2. the broker stages and protects a separate supervisor PID/TID;
3. the remote owner signs a lease for that exact PID/TID and generation;
4. Guardians are registered and Zero is armed;
5. the measured executable FD, supervisor pidfd and private owner-RPC
   endpoint are transferred after ARM, without BPF map FDs or broker secrets;
6. the stub enters enforcing AppArmor and installs Landlock before the
   syscall blindfold; its measured worker inherits both;
7. the owner-thread adapter verifies the supervisor and each kernel-created
   workload pidfd, and binds workload executable identity to the frozen
   FS-verity allow map; and
8. authenticated LOCK is verified to wipe the data key and trigger Guardian
   SIGKILL/reaping of the separate supervisor.

The lifecycle launcher obtains post-ARM workload pidfds through
`clone3(CLONE_PIDFD)`; it does not call the intentionally blocked
`pidfd_open()` syscall. The owner-control RPC is serviced on the original
seal-owner thread, inside the Guardian-aware encrypted receive path.

Evidence and limits are recorded in
`docs/CP161-CP166-KERNEL-FIRST-LAUNCH-INTEGRATION.md`. This validates the
broker/supervisor bridge on disposable AArch64 QEMU; it is not native
hardware qualification or a live production deployment.

## Still open — application dispatch and release integration

1. The supervisor retains a kernel-admitted group, but its public
   SPAWN/STOP/QUERY command protocol and end-to-end measured workload
   dispatcher are not yet implemented. It must validate signed app-manifest
   entries, launch the exact measured source, verify the returned pidfd
   through the owner thread and release the app gate only after success.
2. Integrate Mini Horizon V2 provider registration/assignment and Arcum Auth
   authorization with this dispatch path; complete AMF/ANP routing and the
   Terminal V4 pilot.
3. Package the exact AppArmor inherit-exec rule for each deployed measured
   supervisor executable path and re-run the confinement acceptance checks.
4. Complete native KVM/Firecracker/jailer/TPM, power-loss/provider rollback,
   independent security review and signed release/upgrade/backup operations.

CP156's anonymous sealed MFD_EXEC image remains a distinct prototype feature;
it is not an FS-verity manifest measurement and must not be substituted for
the signed measured-source path. No unmeasured fallback is permitted.

Native KVM/Firecracker/TPM, physical power-loss/provider rollback,
independent security review, live SSDB GRID/Arcum Auth/AMF integration,
Terminal V4 pilot and signed release operations also remain open. Overall
Zero Horizon remains PARTIAL.
