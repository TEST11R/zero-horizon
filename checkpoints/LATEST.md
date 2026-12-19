# Zero-Horizon Checkpoint — ZH-CP-037 (real broker-owner QEMU e2e pilot)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh037-broker-owner-e2e
Parent: ZH-CP-036 (81ed750)

CP-037 exercises the actual broker daemon and owner code together in a
disposable AArch64 QEMU guest across three fresh boots. The real owner
generates its keys and encrypted volume, completes the pinned mutual
owner/broker handshake and signs the second-phase supervisor lease. The
broker authorizes the pending TASK_STORAGE record, loads/pins 14 BPF LSM
links, arms and publishes SEALED, verifies the enforcing AppArmor profile,
applies Landlock and seccomp, then accepts the owner's key-release command.
The owner reaches KEY_HELD and completes authenticated PUT/GET on the same
still-open channel after the seal is active.

AppArmor policy loading is now done during broker startup before BPF hooks
are attached, because the parser's dynamic loader needs getattr on trusted
libraries. The broker does not enter the AppArmor profile at that time;
transition remains after the signed owner lease and successful BPF arm.
Landlock and seccomp follow. Failure at any stage remains fail-closed.

Three fresh Oracle 7.0.0-1017 AArch64 QEMU TCG boots passed. Each log records
the 14 BPF links, owner lease promotion, SEALED, AppArmor enforce label,
Landlock restriction, seccomp state, KEY_HELD and same-session authenticated
PUT/GET marker. There were no kernel panic, BUG or workqueue warnings.

Regression passed: native AArch64 make clean all, native AArch64
make test-portable, x86-64 make clean all CC=x86_64-linux-gnu-gcc
(compile-only), final native AArch64 rebuild, test-only broker/owner builds,
the CP037-aware source custody checker, shell syntax, Python checker
compilation and git diff --check.

Important limit: the e2e broker is compiled from the real broker source with
ARCUM_TEST_HOOKS. Its test-only option bypasses only the outer nested
KVM/Firecracker/jailer capability gate; secretmem, BPF LSM, BTF, AppArmor
and Landlock are still checked and required. The owner e2e binary contains
the actual owner protocol plus a test-only same-channel PUT/GET switch. This
is a QEMU integration pilot, not a normal production-capable/hardware-attested
runtime and not proof against provider/hypervisor root.

Still open: normal production broker on KVM/Firecracker/jailer-qualified
environment; independent hardware attestation and host-confidential key
release; durable lease expiry/revocation/credential/owner-death/restart
lifecycle; high-fan-in CAS and full group/task/namespace lifecycle; measured
exec bprm enforcement; broker/key-release recovery journal and reboot test;
native x86-64 runtime; independent kernel/BPF security review.

ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED and protected Mini Horizon
composition stays blocked. Shared integration checkout remains untouched.
No ordinary-host arming, production deployment or push was performed.
