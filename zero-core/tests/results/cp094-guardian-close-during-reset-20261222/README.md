# CP094 — Guardian close during the task_alloc progress-reset window

Date: 2026-12-22
Branch: work/cp094-guardian-close-during-reset-20261222
Base: CP093

## Direct race injection

CP094 adds a test-only pre-progress usercopy fault point to the real sleepable
BPF LSM task_alloc program. It is enabled only through the explicit test helper
and runs strictly after the in-flight admission CAS and before the
reaper-progress map lookup/reset. Existing CP058 usercopy rollback behavior
remains separate and unchanged.

The guest creates a missing page in the supervisor's address space, registers
it with a supervisor-owned userfaultfd, and passes that UFFD descriptor to the
owner. A real supervisor fork then faults inside task_alloc. The owner
observes the pagefault and verifies the exact admission state is open with one
in-flight ticket and that inventory slot 63 remains ACCEPTED.

Both real Guardian processes are enrolled, receive their descriptor handoff,
ACK attachment, and are present before ARM. The owner triggers the primary
Guardian's test-only on-demand revoke command. That Guardian calls the actual
arcum_seal_revoke_group_now() path, which closes admission and waits for the
in-flight ticket.

Before releasing the userfaultfd page, the owner independently reads the
admission state and proves CLOSED=1, in_flight=1; it also confirms the
previous ACCEPTED progress value is unchanged. Only then does it resolve the
page fault. The fork completes, task_alloc publishes identity and completes
the ticket, and the Guardian's drain reaches zero. The primary then reaps the
supervisor and newly created workload and sends the normal completion token to
the standby Guardian.

## Acceptance — three fresh AArch64 QEMU TCG boots

All 3/3 boots passed. Every serial log contains:
- both Guardian slots registered and attached before ARM;
- real task_alloc paused after admission CAS and before progress reset;
- primary Guardian closed admission while the ticket remained held;
- stale ACCEPTED progress unchanged while close was waiting;
- admission drain reached CLOSED with zero in-flight tickets after release;
- bounded task iterator reported 258 scanned, 2 matched, 2 signalled, 0 failed;
- supervisor and workload were both killed and reaped;
- ZH094_GUARDIAN_CLOSE_DURING_PROGRESS_RESET_PASS.

Three compressed serial captures and the exact three initramfs inputs are
retained in this directory. The QEMU runner input hashes are also preserved.

## Regression

- Full Zero Core build and portable test suite: PASS.
- Native Zero process-lifecycle suite: PASS, 13 scenarios.
- Ten additional consecutive native lifecycle suite repeats: PASS.
- Exact 36-command BPF UAPI enum check: PASS.
- Production BPF source-custody checker, Python compile and shell syntax checks:
  PASS.
- Full Mini Horizon component CI: PASS, including generated Python/Rust peer
  interoperability and optimized release build. One pre-existing
  recovered-client-process test remains explicitly ignored by the checked-in
  component CI contract.

## Boundary

CP094 directly qualifies the close-during-reset interleaving in the stated
AArch64 QEMU TCG guest using the actual BPF admission hook and registered
Guardian reaper path. It does not qualify real host reboot reconstruction,
BPF map/link restoration, physical power-loss durability, malicious
host/provider anti-rollback, native KVM/Firecracker/jailer, other kernel
architectures, or independent kernel/BPF/LSM review. Production Zero/Mini
Horizon process composition and application integration remain incomplete.
ZH-015 and the overall Zero Horizon release remain PARTIAL.

## Host qualification boundary

The connected era host is AArch64 Linux 7.0.0-1017-oracle. It has no
/dev/kvm, no /dev/tpm0, no /dev/tpmrm0, and no TPM sysfs device; the
platform is ARM64 and exposes neither Intel vmx nor AMD svm flags. It does
expose /dev/vhost-vsock. Therefore, CP094 guest matrix is QEMU TCG software
emulation only. This server cannot certify native KVM acceleration or a
hardware TPM monotonic counter. The missing devices and resulting boundary
are recorded in host-capability-boundary.txt.
