# CP094 — Guardian close during reaper-progress reset

## Direct interleaving

CP094 adds a disposable, explicit userfaultfd fault point to the real sleepable
BPF LSM task_alloc program. The point runs after the atomic in-flight admission
CAS and before the slot-scoped reaper-progress lookup/reset. Normal production
initialization does not create the test map or set its stage selector. The
existing later CP058 held-fork copy/rollback path remains separately gated.

The test creates a missing page in the supervisor's address space and
registers it with a userfaultfd created inside that supervisor. The descriptor
is passed to the owner through SCM_RIGHTS. A real supervisor fork then blocks
inside task_alloc at the pre-reset fault point.

Before that fork, the test seeds workload inventory slot 63 to ACCEPTED.
The owner verifies the exact admission state is open with one in-flight
ticket and that slot 63 remains ACCEPTED. It has already enrolled the
supervisor, launched both Guardian processes, registered both frozen Guardian
slots, passed their descriptor handoffs and received both attach ACKs. ARM
succeeds with both Guardians present.

The owner sends an on-demand test command to the registered primary Guardian.
That Guardian calls the production arcum_seal_revoke_group_now() entry point.
The real BPF revoke iterator atomically sets CLOSED and the Guardian waits in
the admission drain. Before resolving the userfaultfd page, the owner
independently reads the shared admission map and requires CLOSED=1 with one
in-flight ticket. It also requires the old ACCEPTED progress state to remain
unchanged.

Only after those assertions does the owner resolve the userfaultfd page.
The fork completes, task_alloc resets progress and publishes the child
identity, and the completion path releases the ticket. The Guardian drain
then reaches zero, and the primary Guardian's normal reaper finds and kills
both the supervisor and its newly created workload. It sends the standard
completion token to the standby Guardian.

## Acceptance

Three fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG boots passed (3/3). All
three prove the exact close-during-reset interleaving:
- both Guardian slots registered and attached before ARM;
- task_alloc paused after admission CAS, before progress reset;
- primary Guardian closed admission while in_flight remained one;
- slot 63 remained ACCEPTED while the ticket was held;
- after UFFD release, the drain reached CLOSED/in_flight=0;
- the bounded Guardian reaper scanned 258 tasks, matched two, signalled two,
  and reported zero failures;
- both supervisor and workload were reaped;
- ZH094_GUARDIAN_CLOSE_DURING_PROGRESS_RESET_PASS emitted.

The full Zero Core build and portable tests, native lifecycle suite (13
scenarios), 10 additional lifecycle repeats, exact 36-command BPF UAPI enum
check, production source-custody checker, shell syntax checks, and full Mini
Horizon component CI all passed. One existing recovered-client-process
fixture remains ignored by the Mini Horizon CI contract.

Evidence and checksums:
zero-core/tests/results/cp094-guardian-close-during-reset-20261222/

## Qualification boundary

The connected era host is AArch64 Linux 7.0.0-1017-oracle. It has no /dev/kvm,
no /dev/tpm0, no /dev/tpmrm0 and no TPM sysfs device. It has /dev/vhost-vsock.
Therefore these guests run under QEMU TCG software emulation. This host cannot
qualify native KVM acceleration or hardware TPM monotonic counters.

CP094 closes the specific Guardian-close-during-progress-reset race test
gap. It does not qualify real host reboot reconstruction, BPF map/link
restoration after reboot, physical power-loss durability, malicious
host/provider anti-rollback, native hardware/KVM/Firecracker/jailer, other
kernel architectures, or independent kernel/BPF/LSM review. Production
Zero/Mini Horizon app composition, canonical SSDB/Auth/AMF integration,
Terminal V4 live pilot and signed operational release remain incomplete.
ZH-015 and overall Zero Horizon remain PARTIAL.
