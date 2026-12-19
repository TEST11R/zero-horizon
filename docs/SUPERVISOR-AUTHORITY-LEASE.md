# Supervisor authority lease

This module introduces a signed, domain-separated lease format. The owner
signature binds the existing owner/broker/measurement/challenge/ephemeral
handshake fields to a specific 64-bit pid_tgid and monotonically increasing
generation. Checks require the exact thread identity and generation. Higher
signed generations rotate the lease; an active subject can revoke its own
lease. Replayed generations and mismatched threads fail closed.

At the CP-033 primitive checkpoint this module was not yet connected to
broker authentication or kernel TASK_STORAGE. CP-035 adds an encrypted
owner-signed session lease to the production owner/broker channel and uses
successful verification to promote a pending TASK_STORAGE supervisor record
before arm. The current production BPF command owner remains the exact
pid_tgid captured by arcum_seal_init(). Credential persistence, lease expiry,
active revocation, owner-thread death cleanup, durable generation, restart
recovery and cross-process delegation remain open.

## CP-035 broker/session integration

The lease primitive is now connected to the production owner/broker handshake.
After the pinned mutual handshake, the broker sends an encrypted request that
names its exact local pid_tgid and a monotonic session generation. The owner
signs a domain-separated transcript bound to the original handshake hash,
owner and broker identities, measurement, subject and generation. The broker
verifies the signature and replay window before returning the positive lease
acknowledgement.

Production broker startup now leaves its seeded TASK_STORAGE supervisor
record in PENDING state. It promotes the record and calls arcum_seal_arm()
only after the signed lease is verified. The BPF task_alloc policy rejects
spawns from pending records. AppArmor, Landlock and seccomp are applied only
after the lease-authorized arm. Both production owner connection paths use
the lease-aware owner handshake.

The socketpair integration test exercises the real encrypted handshake
functions and verifies tampered-signature rejection, replay rejection and
higher-generation renewal. The QEMU guest proves pending records cannot spawn
before the test-only lease promotion and re-runs the production TASK_STORAGE
descendant policy tests.

This is not a complete supervisor lifecycle: the kernel record stores a
nonzero 64-bit cookie derived from the verified proof digest rather than the
full proof, and the broker's session generation is not persisted across daemon
restart. Lease expiry, remote revocation, owner-thread death cleanup, durable
credential rotation, full daemon/remote-owner QEMU integration and restart
recovery remain open.

## CP-037 daemon/client integration

The actual production broker and owner processes now complete the signed
lease and owner key-release sequence together in three fresh Oracle AArch64
QEMU guest boots. The owner completes a same-channel authenticated PUT/GET
after the broker has sealed, entered AppArmor enforce mode, applied Landlock
and installed seccomp. The guest-only broker test waives only the outer
nested-hypervisor availability gate; the in-guest security primitives remain
required. Durable lease expiry/revocation, generation persistence, owner
death/restart and outer-host attestation remain open.

## CP-038 durable seal-generation gate

The broker now seeds the supervisor-lease authority's highest generation from
the local seal-recovery journal before listening. It requires a fresh signed
lease for the next generation when a prior PREPARING/ARMING/ARMED record is
found. That proof is required to mark the previous generation RECOVERED,
start the next generation and authorize the pending TASK_STORAGE supervisor.
The BPF group-budget generation is synchronized before enrolment and arm.

This persists seal generations across broker process restart as long as the
local journal is preserved and trusted. The file is not a hardware monotonic
counter or cryptographically authenticated against host root; rollback or
replacement by a sufficiently privileged operator remains possible. Durable
per-reconnect lease generation, expiry/revocation and owner-death cleanup
remain open.
