# Zero-Horizon Checkpoint — ZH-CP-038 (broker recovery journal gate)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh038-broker-recovery-gate
Parent: ZH-CP-037 (e115d88)

CP-038 integrates the existing seal-recovery journal into the production
broker's startup and key-release path. After acquiring its singleton lock,
the broker reads and validates the journal before creating the listener.
A clean state durably begins PREPARING at the next generation. An interrupted
PREPARING/ARMING/ARMED state remains pending and requires a fresh channel-bound
owner-signed lease before the old generation can be closed and the next one
armed. Corrupt or unsafe journal state and generation overflow stop startup
before the broker socket exists.

A new exact-owner, pre-enrollment API synchronizes the journal-selected
generation into the BPF group-budget record and in-memory TASK_STORAGE
generation before the broker is enrolled. The owner lease generation, pending
supervisor record and atomic child-spawn budget therefore share the same
generation. The broker records ARMING before promotion/arm and writes ARMED
only after BPF, AppArmor, Landlock and seccomp succeed. A failed journal write
blocks commands/key release.

AppArmor now permits file locking only under /run/** so flock/fsync of the
private journal functions in the broker profile.

Seven final QEMU runs passed on the exact Oracle 7.0.0-1017 AArch64 kernel:
three clean IDLE->PREPARING->ARMED generation-1 sessions; three seeded
interrupted ARMED generation-1 sessions that required owner proof and
advanced to ARMED generation 2; one corrupt-journal session rejected before
socket creation. All successful owner sessions reached KEY_HELD and completed
same-channel authenticated PUT/GET. No kernel panic, BUG or workqueue warning
was detected.

Final build and regression: native AArch64 clean all and portable tests pass;
x86-64 cross-build passes compile-only; final native AArch64 rebuild passes;
recovery-aware custody checker, AppArmor parser, shell syntax, Python checker
compilation and git diff --check pass.

Limits: this local journal is not a trusted anti-rollback root against host
root/provider hypervisor. The interrupted test seeds a prior ARMED journal
rather than performing a real power cut between journal states. Durable
reconnect lease generation/expiry/revocation, owner-death/restart cleanup,
actual crash/power-loss testing, measured-exec bprm enforcement, broad task
lifecycle, KVM/Firecracker/jailer production qualification, hardware
attestation, native x86-64 runtime and independent kernel/BPF review remain
open. ZH-015 remains PARTIAL; ADR-0001 remains PROPOSED and protected
Mini Horizon composition remains blocked.

No shared checkout modification, ordinary-host arming, production deployment
or push.
