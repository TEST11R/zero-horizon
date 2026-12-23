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

## Still open — production launcher integration

CP159 completes the read-only verification API and its current guest
regression, not the entire production launch adapter.

The separate production sequencing work remains:

1. enroll the owner-signed FS-verity executable manifest before task admission;
2. pre-enroll and authorize the intended supervisor using its signed lease;
3. complete Guardian registration and BPF ARM;
4. let that authorized supervisor fork the workload;
5. call this verifier on the resulting workload pidfd—never reseed it; and
6. release the higher-level application gate only after verification succeeds.

The current isolated userspace lifecycle prototype still creates held
children before its enroll/arm callbacks, so it must not be wired directly
to this kernel-first flow.

CP156's anonymous sealed MFD_EXEC image protects post-copy bytes but is not
an FS-verity SHA-256 manifest measurement. Production must execute the
already-open read-only FS-verity-measured source descriptor or implement a
separately reviewed kernel measurement contract. No unmeasured fallback is
permitted. The tested ext4 filesystem on era returned EOPNOTSUPP for
FS-verity enablement, so this runtime gate needs an appropriately provisioned
guest filesystem/image.

Native KVM/Firecracker/TPM, physical power-loss/provider rollback,
independent security review, live SSDB GRID/Arcum Auth/AMF integration,
Terminal V4 pilot and signed release operations also remain open. Overall
Zero Horizon remains PARTIAL.
