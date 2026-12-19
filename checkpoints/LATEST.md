# Zero-Horizon Checkpoint — ZH-CP-035 (owner-signed supervisor lease gate)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh035-supervisor-broker-integration
Parent: ZH-CP-034 (0e9bd6b)

CP-035 connects the owner-signed supervisor lease to the production
owner/broker session and the TASK_STORAGE admission boundary.

The normal mutual authenticated handshake now completes first. The broker
then sends an encrypted lease request containing its exact pid_tgid and a
monotonic session generation. The owner signs a domain-separated transcript
bound to both pinned identities, measured image and the original
handshake-transcript hash. The broker verifies the signature and replay
window before returning a positive encrypted acknowledgement. Both production
owner connection paths use the lease-aware handshake.

Production broker startup attaches BPF and pre-enrols its own TASK_STORAGE
record as PENDING, with zero spawn permits and no lease cookie. It does not
arm or enter AppArmor, Landlock or seccomp before owner authorization. Once
the owner-signed lease verifies, the broker promotes the pending record,
calls BPF arm, then applies AppArmor, Landlock and seccomp. Arm refuses unless
every enrolled supervisor record has been authorized. TASK_STORAGE records
are 40 bytes and pass the nonzero lease cookie into workload descendants.

Regression passed: native AArch64 make clean all; native AArch64
make test-portable, including the AF_UNIX lease handshake test; x86-64
make clean all CC=x86_64-linux-gnu-gcc (compile-only); CP-035-aware custody
checker; runner syntax and git diff --check. The real owner/broker lease
functions passed their separate AF_UNIX socketpair test for valid proof,
exact subject, transcript binding, tampered-signature rejection, replay
denial and higher generation. The exact Oracle 7.0.0-1017 AArch64 QEMU
runner passed three full-init and three arm boots. Each arm boot proves
PENDING supervisors cannot fork before authorization and revalidates the
64-child group budget and descendant guards.

Limits: the QEMU runs use the direct production seal guest harness, not the
complete production broker daemon and remote owner together. The socketpair
test separately exercises the real lease-exchange functions. The TASK_STORAGE
cookie is a nonzero 64-bit discriminator derived from the verified proof
digest, and broker generation is process-local. Lease expiry/revocation,
durable generation, owner death/restart, high-contention CAS, full group
restart lifecycle, bprm measured-exec enforcement, broker/key-release
recovery, complete clone/task_free/namespace coverage, native x86-64 runtime
and independent kernel/BPF review remain open.

ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED; protected Mini Horizon
launch remains blocked. The shared integration checkout was not changed.
No ordinary-host arming, production deployment or push was performed.
