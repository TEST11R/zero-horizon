# Seal recovery journal

The journal records PREPARING, ARMING, ARMED and RECOVERED transitions
as fixed-size, checksummed, append-only records. A missing journal reports
IDLE. Symlinks, hardlinks, unsafe ownership or permissions, partial records,
checksum failures, sequence gaps, generation rollback and invalid transitions
fail closed. Writes are serialized with flock and fsynced; creation also fsyncs
the containing directory.

The journal is local host storage, not a trusted anti-rollback root. Host root
or a provider hypervisor may roll it back. It does not recover secrets, restore
a sealed kernel state, or automatically restart a workload. A caller must
validate the fresh owner proof before appending the RECOVERED transition.

## Production broker integration and current evidence

The production broker reads and validates this journal before opening its
listener or attaching the production BPF links. It advances a monotonic session
generation, seeds the supervisor-lease replay floor from the durable generation,
and refuses generation overflow. A prior PREPARING, ARMING or ARMED record is
treated as an interrupted session: the broker requires a fresh channel-bound,
owner-signed supervisor lease before marking the old generation RECOVERED and
starting the next generation. It then records ARMING before supervisor
promotion and marks ARMED only after BPF, AppArmor, Landlock and seccomp setup
succeed. The owner-proof gate is not inferred from a local status file.

The disposable Oracle 7.0.0-1017 AArch64 QEMU broker/owner tests exercise clean
startup, an interrupted ARMED journal seeded before startup, fresh owner proof,
generation advancement, same-channel authenticated PUT/GET, and corrupt-journal
fail-closed behavior. Seven fresh CP-039 runs passed: three clean sessions,
three interrupted ARMED sessions recovered into a new generation, and one
corrupt journal refused before listener creation and before BPF attachment.
These tests validate broker startup/recovery gating; they do not simulate
physical storage power loss or prove that an external storage device honored
cache-flush semantics.

The journal remains local host storage, not a trusted anti-rollback root.
Host root or a provider hypervisor may roll it back. It does not restore kernel
state or recover secrets, and it does not automatically restart a workload.
A successful local fsync is not hardware attestation or proof against a
malicious storage stack. Real crash/power-loss qualification, persistent
block-device reboot testing, and independent review remain release gates.

Fault-injection tests cover a partial trailing append and an fsync failure
after a complete record write. A partial record is rejected on the next read.
A complete record whose fsync reports failure is treated as ambiguous: it may
be visible after process restart, and the broker's ARMING/ARMED recovery path
therefore requires fresh owner proof rather than assuming the transition did
not happen.
