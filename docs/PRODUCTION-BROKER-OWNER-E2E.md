# Production broker + owner end-to-end QEMU pilot — ZH-CP-037

## What ran

The test runner boots the actual Arcum broker and owner program sources as
separate AArch64 processes inside a disposable QEMU TCG guest on the exact
Canonical Oracle 7.0.0-1017.21~24.04.1 kernel. The broker binary is compiled
from the real broker source with ARCUM_TEST_HOOKS; the owner binary is the
real owner client source with one test-only switch that performs the
post-unlock object round-trip on the same authenticated channel.

The guest generates a fresh Ed25519/X25519 owner identity, creates an
encrypted Arcum volume using the owner public keys, starts the production
broker daemon in production profile, reads the pre-session broker identity
and measurement for this disposable test, and invokes the actual owner
auth-unlock command with that pinned identity.

The second-phase owner-signed lease is not mocked. The real client and broker
perform the ordinary pinned mutual handshake, then the encrypted
session-lease request/response bound to owner/broker identity, measurement,
handshake transcript hash, exact broker pid_tgid and generation. The broker
promotes its pending TASK_STORAGE record only after the signature verifies.

## Security sequence exercised

The current production startup order is:

1. The broker loads the restrictive AppArmor policy while still unconfined and
   before the BPF LSM hooks are attached. This policy load is a system policy
   setup operation; the broker does not enter the profile at this point.
2. Production BPF links and the pending broker TASK_STORAGE supervisor record
   are created. The broker remains unarmed and does not accept owner commands.
3. The remote owner completes the pinned mutual handshake and signs the
   channel-bound supervisor lease.
4. The broker promotes the pending task record, then runs BPF arm.
5. The broker enters the already-loaded arcum-broker (enforce) profile,
   applies Landlock, and installs seccomp.
6. Only after the previous steps does the broker process authenticated
   commands and accept the owner's signed key-release request.
7. The same owner process and still-open encrypted channel perform an
   authenticated object PUT followed by GET; returned plaintext is compared
   in memory. This avoids launching a new process after the deliberate BPF
   getattr blindfold has been installed.

AppArmor policy loading is deliberately before BPF attachment because the
parser is a short-lived setup child whose dynamic loader needs metadata access
to trusted shared libraries. The AppArmor profile transition remains after
owner lease authorization and successful BPF arm. Failure at either stage
is fail-closed.

## Three-boot result

Three fresh QEMU boots passed. Each boot logged:
- LSM stack includes AppArmor and BPF;
- 14 production BPF LSM links loaded and pinned;
- owner lease authorized the TASK_STORAGE supervisor;
- SEALED published with maps frozen;
- AppArmor profile loaded and arcum-broker (enforce) label verified;
- Landlock filesystem restriction installed;
- owner lease accepted and broker reports BPF/AppArmor/Landlock/seccomp armed;
- owner receives state=KEY_HELD, while broker state shows seal=sealed,
  seccomp=denylist, and key_held=1;
- same-session authenticated PUT/GET succeeds after key release;
- no kernel panic, BUG or workqueue warning.

Evidence:
zero-core/tests/results/oracle-1017-broker-owner-full-e2e-run-{1,2,3}.serial.log.gz

## Test-only boundary and limitations

The normal production probe correctly rejects this QEMU environment because
nested KVM/Firecracker/jailer availability is not established. The broker
test build's --e2e-production-test switch bypasses only those outer-runtime
availability checks. It still refuses to continue unless secretmem, BPF LSM,
BTF, AppArmor and Landlock are present and usable. The test build does not
claim hardware attestation, SEV-SNP/TDX, protection from provider/hypervisor
root, or a production-capable runtime.

The owner test binary adds only a same-session PUT/GET test hook; it uses the
real key files, crypto operations, mutual handshake, signed lease, encrypted
channel, UNLOCK protocol and object request/reply parser. It is not a protocol
mock. The normal production arcum-owner binary does not include this switch.

The AppArmor policy is loaded before BPF attach, then applied after owner
authorization and arm. This is a required startup ordering constraint caused
by the parser's dependency on dynamic-loader metadata operations.

CP-037 qualifies the full daemon/client integration in a disposable guest;
it does not finish ZH-015. Remaining gates include normal production binary
execution in an environment that passes the KVM/Firecracker/jailer probe,
outer-host attestation/key release, durable lease lifecycle, measured-exec
bprm enforcement, broker/key-release crash recovery, broad task lifecycle
coverage and independent kernel/BPF security review.
