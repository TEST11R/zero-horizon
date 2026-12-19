# Production broker seal-recovery integration — ZH-CP-038

## Broker startup gate

Production broker startup now acquires its singleton lock and reads the
seal-recovery.log journal before creating or listening on the broker Unix
socket. A missing/IDLE or previously RECOVERED journal begins the next
monotonic seal generation and durably appends PREPARING. A PREPARING, ARMING
or ARMED state from an earlier process is retained and marked as requiring
fresh owner proof. Corrupt, unsafe, truncated, symlinked, aliased or
unreadable journal state and generation overflow stop startup before the
listener is exposed.

The broker seeds the owner-lease authority's highest generation from the
journal's prior generation. The first new lease must therefore be signed for
the next generation. Before BPF enrolment, the broker calls
arcum_seal_set_group_generation() on the original seal-owner thread. The API
requires the exact original owner pid_tgid, a nonzero generation, sealed state
still zero, no protected member enrolled and no supervisor authorized. It
also requires the single group-budget record to agree with the current
in-memory generation and policy.

The API updates the BPF group-budget record and in-memory task generation
together. The pending broker TASK_STORAGE record is then seeded using that
same generation. This keeps the signed lease, TASK_STORAGE supervisor record
and atomic spawn budget in one generation domain.

## Lease-authorized recovery transition

A new owner session still uses the real pinned mutual owner/broker handshake
and channel-bound Ed25519 lease. After verification, the broker checks the
lease generation against the journal-selected session generation.

For a prior interrupted PREPARING/ARMING/ARMED state:
1. Require supervisor_lease_verified from the authenticated channel.
2. Mark the prior generation RECOVERED through the journal's owner-proof gate.
3. Begin the next generation as PREPARING.
4. Persist ARMING before supervisor promotion and BPF arm.
5. Promote the pending TASK_STORAGE supervisor with the owner proof.
6. Arm BPF, enter the already-loaded AppArmor enforcing profile, apply
   Landlock and install seccomp.
7. Persist ARMED only after all confinement steps have succeeded.
8. Only then mark the broker sealed and accept owner commands/key release.

On a clean first startup, step 2 is not required: PREPARING was recorded
before the listener, and a fresh signed lease authorizes its transition to
ARMING/ARMED. Any journal write or transition failure halts before key release.
A failed or interrupted attempt leaves a nonterminal journal state so the
next startup requires another fresh owner proof.

## AppArmor journal locking

The durable journal uses flock() and fsync/atomic append under the broker's
private runtime directory. The AppArmor broker profile now grants k
(file-lock) permission only beneath /run/** (/run/** rwk,), alongside the
existing runtime read/write policy. Other profile filesystem grants are
unchanged. The parser still loads the policy before BPF attachment; the broker
enters the profile only after the owner lease and BPF arm.

## QEMU qualification

The real broker/owner e2e runner was extended with three journal fixtures on
the exact Canonical Oracle 7.0.0-1017.21~24.04.1 AArch64 kernel under QEMU TCG.

### Fresh journal — three boots

Each boot observed IDLE generation 0, began PREPARING generation 1 before
socket creation, synchronized the BPF group generation to 1, accepted a
signed owner lease for generation 1, persisted ARMING then ARMED generation
1, entered KEY_HELD and completed authenticated same-channel PUT/GET.

### Interrupted ARMED journal — three boots

Each boot started from a valid journal fixture with generation 1 and state
ARMED. The broker detected the interrupted prior generation and required
fresh owner proof. The real owner signed a fresh lease for generation 2.
Each run then:
- closed generation 1 to RECOVERED only after the owner proof;
- began generation 2 as PREPARING;
- synchronized BPF group/TASK_STORAGE generation to 2 before enrolment;
- persisted ARMING, promoted the pending supervisor and armed BPF;
- persisted ARMED generation 2 after AppArmor/Landlock/seccomp;
- reached KEY_HELD and completed same-channel authenticated PUT/GET.

### Corrupt journal — one boot

A malformed journal fixture caused the broker to log
recovery journal invalid or unsafe and exit before creating the broker socket.
The guest verified that no socket was exposed and emitted the corrupt-journal
fail-closed marker. No owner session or key release occurred.

Evidence:
- zero-core/tests/results/oracle-1017-broker-recovery-fresh-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/oracle-1017-broker-recovery-interrupted-armed-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/oracle-1017-broker-recovery-corrupt-journal-run-1.serial.log.gz

## Guarantees and limits

This journal is durable local crash-state evidence. It detects accidental
process/VM interruption when the journal is preserved, enforces ordered
transitions, and rejects malformed or unsafe records. It is not a hardware
monotonic counter, TPM-sealed state, or trusted anti-rollback root. A
sufficiently privileged local host root or provider/hypervisor operator can
modify, replace, delete or roll back the journal. CRC detects corruption but
does not authenticate records against that attacker.

The interrupted-ARMED QEMU scenario seeds a valid prior journal fixture before
boot; it exercises the broker's real recovery code and owner proof but does
not physically crash and reboot a running VM between ARMING/ARMED writes.
A separate destructive crash/power-loss matrix is still needed.

The journal persists seal-generation transitions, not every subsequent
authenticated channel reconnect generation. The broker's in-process lease
authority remains monotonic for its lifetime, while durable reconnect lease
expiry/revocation and generation persistence across all reconnects remain
open. Owner-thread death/restart, explicit remote lease revocation, durable
credential rotation and provider-root anti-rollback require further design.

CP-038 therefore advances recovery wiring but does not close ZH-015, establish
host confidentiality, or authorize protected Mini Horizon deployment.
