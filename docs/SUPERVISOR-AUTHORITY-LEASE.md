# Supervisor authority lease

This module introduces a signed, domain-separated lease format. The owner
signature binds the existing owner/broker/measurement/challenge/ephemeral
handshake fields to a specific 64-bit pid_tgid and monotonically increasing
generation. Checks require the exact thread identity and generation. Higher
signed generations rotate the lease; an active subject can revoke its own
lease. Replayed generations and mismatched threads fail closed.

The module is deliberately not described as production supervisor authority.
It is not yet connected to the broker's owner-auth session, the BPF owner map,
kernel task storage, credential persistence, owner-driven revocation, thread
death cleanup, pidfd lifecycle, restart recovery, or cross-process delegation.
The current production BPF owner remains the exact pid_tgid captured by
arcum_seal_init(). Wire-up requires a reviewed enrollment and boot-order
contract before the kernel is armed.
