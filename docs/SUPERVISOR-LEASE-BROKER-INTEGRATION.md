# Owner-signed supervisor lease: broker and TASK_STORAGE integration — ZH-CP-035

## Protocol

The normal mutual owner/broker handshake remains the first phase. Both sides
authenticate the pinned Ed25519 identities and the expected local measurement,
derive the encrypted channel, and retain the SHA-256 hash of the exact handshake
transcript.

Inside that authenticated channel, the broker issues a lease request:

- AZLQ1
- exact local 64-bit pid_tgid (big-endian)
- monotonically increasing broker-session generation (big-endian)

The owner signs a domain-separated transcript containing the owner public key,
broker public key, measured image identity, original handshake transcript hash,
the exact requested pid_tgid, and the generation. The owner returns:

- AZLP1
- the same subject and generation
- the 64-byte Ed25519 signature

The broker verifies the signature against the pinned owner key and its own
pinned identity. It rejects a generation not strictly greater than the last
accepted generation, mismatched subject/generation, malformed frames and an
invalid signature. It returns an encrypted AZLA1 only after verification;
otherwise it sends AZLD1 and aborts the channel. The owner does not mark its
channel lease verified until the positive acknowledgement arrives.

## Broker boot and arm ordering

Production broker startup now attaches the production BPF links and
pre-enrols the broker's own task in TASK_STORAGE with PENDING role,
zero spawn permit and zero lease cookie. It does not publish sealed=1, enter
AppArmor, apply Landlock, or install seccomp at this point.

On the first verified owner lease, the broker calls
arcum_seal_authorize_supervisor() with the channel's exact subject,
generation and verified proof digest. The function requires the original
seal-owner thread, a retained live pidfd for the subject, the current group
generation, an active pending TASK_STORAGE record and a nonzero proof digest.
It promotes the record to SUPERVISOR, grants the configured group spawn
budget and sets a nonzero lease cookie derived from the verified digest.
arcum_seal_arm() refuses to arm unless every pre-enrolled member has been
authorized.

Only after this transition does the broker run arcum_seal_arm(), load and
apply the enforcing AppArmor profile, apply Landlock, install seccomp and
accept encrypted owner commands. A failed or unauthenticated connection
cannot promote the pending record or trigger arm.

Subsequent owner connections require a fresh, higher-generation signed
session lease and the same exact broker pid_tgid. The first successful lease
promotes the immutable kernel TASK_STORAGE record; later reconnect leases
refresh the authenticated channel session, but do not rewrite frozen kernel
records.

## Verification

The portable integration test runs the real owner/broker lease handshake
implementations over an AF_UNIX socketpair on separate threads. It checks a
valid session, exact subject binding, transcript-hash binding, a tampered
signature (the authority must remain unchanged), replayed generation denial,
and higher-generation renewal.

The exact Oracle 7.0.0-1017 AArch64 QEMU guest test verifies both enrolled
records are denied spawn while PENDING, then test-authorizes them and runs the
existing production descendant admission, shared budget, guard and arm
tests. This validates the TASK_STORAGE pending-to-authorized gate in the real
BPF verifier/runtime.

The source custody checker asserts the production broker calls the lease-aware
handshake before the promotion helper, promotion precedes BPF arm, and
AppArmor/Landlock/seccomp follow arm. The owner executable uses the lease-aware
handshake in both production connection paths.

## Limits

The six QEMU boots use the direct seal guest harness and a test-only synthetic
proof digest to exercise the kernel promotion API; they do not run the complete
production broker daemon and remote owner together in QEMU. The AF_UNIX
socketpair test separately exercises the real cryptographic channel exchange.
Therefore CP-035 does not claim an end-to-end deployed owner-to-daemon-to-BPF
proof.

The current TASK_STORAGE cookie is a nonzero 64-bit discriminator derived from
the first eight bytes of the verified SHA-256 proof digest; the BPF program
checks that it is present and inherits it. It does not recompute or compare the
full digest in BPF. The broker authority state is in-process and monotonic only
for the lifetime of that broker process. Credential persistence, explicit
remote revocation, lease expiry, supervisor death/restart and anti-rollback
remain open. Broker restart recovery and durable key-release gating are not
implemented by this checkpoint.

## CP-037 actual broker + owner guest integration

CP-037 executes the actual broker daemon and owner client together in three
fresh Oracle 1017 AArch64 QEMU boots. The second-phase signed lease is the
production protocol, not a mocked signature. The owner completes KEY_HELD
and performs authenticated PUT/GET on the still-open channel after the broker
has sealed and applied AppArmor, Landlock and seccomp.

The parser startup constraint is now explicit: load the AppArmor policy
before BPF links are attached, then apply the enforcing profile only after
lease-authorized supervisor promotion and BPF arm. This preserves fail-closed
owner gating while allowing the parser's loader to inspect its trusted
dependencies before the BPF getattr blindfold is active.

The guest-only test broker waives nested KVM/Firecracker/jailer availability
and still requires all in-guest security primitives. It is not evidence of
hardware attestation or a production-capable outer runtime.
