# Owner channel and data-key lease lifecycle

## Two distinct lifetimes

Arcum Zero now tracks two separate leases in the production broker.

1. **Owner channel lease.** Each authenticated AF_UNIX owner connection obtains a fresh owner-signed, transcript-bound supervisor lease. The broker revokes that connection's in-process authority when the socket closes. The highest accepted generation remains as a replay floor; a later connection must present a strictly higher generation. A stalled connection is bounded by the broker's five-second socket timeout.
2. **Held data-key lease.** Once UNLOCK releases the data-encryption key into broker secret memory, a monotonic inactivity deadline is established. The default TTL is 300 seconds. Each successfully authenticated owner channel while the key is held, and each successfully processed command on that channel, renews the inactivity deadline. The accept loop waits only until the remaining deadline and wipes the data-key region when it expires. Expiry sets the externally reported broker state back to GATED; a later owner must authenticate and unlock again.

The deadline uses CLOCK_MONOTONIC; wall-clock changes do not extend it. Lease generation rollback, zero TTL, zero time and deadline overflow are rejected.

## Explicit owner lock

The owner can immediately revoke the held data key over the authenticated channel:

    arcum-owner auth-lock \
      --runtime /run/arcum \
      --owner /secure/owner \
      --broker-pin "$TRUSTED_BROKER_PIN" \
      --expect "$TRUSTED_MEASUREMENT"

The broker returns the exact authenticated receipt "OK state=GATED", clears the DEK and other non-channel secret bytes, retains the channel just long enough to complete the receipt, writes GATED, and then revokes the channel lease when the socket closes. Locking does not detach or unseal BPF hooks. A fresh signed owner exchange is required for subsequent unlock or object access.

The key-lease state machine is implemented in zero-core/src/owner_key_lease.c; broker integration is in zero-core/src/broker.c. Host-independent tests cover exact expiry boundary, monotonic generation rules, refresh, revoke, idempotence, overflow and stale-generation denial. The handshake integration test covers channel-close revocation, retained generation replay floor, stale-generation rejection and higher-generation reconnect.

## Qualification evidence

CP-047's extended production-broker/owner guest runner uses the existing Oracle 7.0.0-1017 AArch64 QEMU TCG environment and a real ext4 fs-verity volume. In each of three fresh guest boots it:
- creates owner keys and a real encrypted volume;
- creates an owner-signed fs-verity executable manifest;
- starts the production broker implementation with only the documented test-only outer KVM/Firecracker/jailer capability bypass;
- completes the signed owner exchange, BPF/AppArmor/Landlock/seccomp arm and authenticated PUT/GET;
- sends LOCK on the same already-running authenticated owner channel;
- verifies the broker state file reports GATED, key_held=0, and seal=sealed;
- verifies both the explicit-lock audit event and the owner-channel revocation event.

Logs and input hashes:
- zero-core/tests/results/oracle-1017-zh047-owner-key-lease-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/oracle-1017-zh047-owner-key-lease-input-sha256.txt

The QEMU test validates the explicit lock path and channel-close revocation. The five-minute real-time expiry is covered by deterministic monotonic unit tests, not by waiting five minutes in the guest. The ordinary production (non-test-hook) broker and owner binaries compile; this guest's outer-runtime bypass remains test-only.

## Important remaining security boundary

This CP does NOT implement dynamic revocation or expiry of the kernel's frozen TASK_STORAGE supervisor admission record after BPF arm. That map is frozen before the seal is published. Socket close revokes the broker's current userspace channel authority, and the five-minute lease/LOCK wipes the held data key, but neither operation currently removes the already-frozen supervisor record or invalidates descendants already admitted under that static boot-time record. Dynamic kernel-side lease generation/expiry/revocation and group teardown remain open security work.

The local recovery journal is still not a trusted anti-rollback root against host root or a provider hypervisor. Physical power-loss/reboot tests, normal production KVM/Firecracker/jailer qualification, hardware attestation, native x86 hardware-host tests, wider task/namespace lifecycle races and independent kernel/BPF review also remain open. Do not interpret these tests as production release or host-root-confidentiality evidence.
