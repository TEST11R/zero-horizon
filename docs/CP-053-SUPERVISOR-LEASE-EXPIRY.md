# CP-053 — owner-signed supervisor expiry and deadline-bound task admission

Date: 2026-12-20
Branch: work/zh050-lock-witness-authority
Base: CP-052 / 89a2827818fbc551fdf2f34fb056db3ca50c138e

## Contract

The owner-signed supervisor session transcript now binds a fixed 24-hour lifetime (ARCUM_SUPERVISOR_SESSION_LEASE_TTL_NS). The transcript domain changed to v2 so a signature over the older unbounded transcript cannot be interpreted as a time-bounded lease. After verifying the owner signature, the broker creates an absolute CLOCK_MONOTONIC deadline. Overflow, malformed monotonic time and zero/expired deadlines fail closed.

The absolute deadline is stored in the supervisor authority object and passed to arcum_seal_authorize_supervisor. The BTF-described TASK_STORAGE record is now 48 bytes and includes lease_expires_ns. The sleepable bpf_lsm_task_alloc hook:
1. reads the parent record's deadline and rejects zero;
2. calls bpf_ktime_get_ns() and rejects now >= deadline;
3. re-fetches TASK_STORAGE because the helper invalidates previous map-value pointers;
4. revalidates the exact inherited deadline and current group/generation/policy/role;
5. writes the same immutable deadline into the workload child record.

A workload still receives no spawn permit. The broker command loop uses arcum_channel_socket_recv_until with the same absolute deadline. The receive routine applies one monotonic deadline to the complete encrypted frame (header and body), polling idle sockets and using nonblocking reads so an idle or slowly fragmented frame cannot hold the broker past lease expiry. On expiry the broker halts through the fail-closed path and wipes the held key. The broker rechecks the lease before and after frame receive, including the timeout/error path.

## Tests and evidence

- arcum-supervisor-lease-test: signed TTL, exact subject, expiry-1 accepted, expiry and expiry+1 denied, replay denial, revocation and generation rotation.
- arcum-supervisor-lease-handshake-test: signed session TTL, exact principal/measurement/handshake binding, deadline boundary, replay denial, close revocation and higher-generation reconnect.
- arcum-channel-socket-test: normal two-way encrypted frame, complete frame within deadline, already-expired idle receive denial, partial-header expiry, truncation, oversize and AEAD tamper. The channel is cleared on failure.
- python3 zero-core/scripts/check-bpf-command-custody.py: PASS; checker requires the 48-byte BTF record, ktime deadline test, parent TASK_STORAGE refresh, inherited deadline, broker deadline-bound receive and broker expiry checks.
- make -C zero-core test-portable: PASS, including exact supervisor deadline, signed handshake and absolute-deadline channel transport tests.
- make -C zero-core all: PASS on native AArch64; BPF custody checker and runner shell syntax PASS.
- make -C zero-core BIN=bin-x86 CC=x86_64-linux-gnu-gcc all: PASS (x86-64 compile-only).

Final QEMU acceptance against the deadline-bound frame reader passed: production BPF matrix 9/9 fresh AArch64 QEMU TCG boots (full-seal-init 3/3, arm-success 3/3, lease-expiry 3/3); signed-manifest production broker/owner path 3/3 fresh boots. Every broker-owner run also passed the CP-051 same-channel-after-LOCK denial marker and ended GATED/sealed/key_held=0. Retained serial logs and SHA-256 inventory: zero-core/tests/results/zh053-supervisor-lease-expiry-20261220/evidence.md.

## Scope and limitations

This is a fixed-expiry / deny-new-task milestone, not full dynamic group revocation. It prevents a supervisor from creating new workload descendants at or after its deadline. It does not proactively terminate, freeze or revoke the authority of descendants that were already running when the deadline passed. No lease renewal protocol or mutable frozen-map revocation mechanism was added. The broker halts when it observes expiry, but already-admitted descendants are not yet proactively reaped by a kernel/Zero-owned teardown protocol.

Still open for ZH-015: proactive/bounded teardown of existing descendants, owner death and process restart semantics, durable supervisor generation/revocation floor, reconnect/renewal model, disconnect/receipt/replay/concurrency races, task_free/exit/reap/PID-reuse/namespace and high-fan-in races, trusted host/provider anti-rollback, physical power-loss, normal production KVM/Firecracker/jailer and host attestation, native x86 hardware and independent kernel/BPF review. ZH-015 remains PARTIAL; ZH-004 remains BLOCKED; ADR-0001 remains PROPOSED.

The production broker-owner QEMU path retains the CP-047 test-only outer nested-KVM/Firecracker/jailer capability bypass. QEMU TCG evidence is not hardware isolation, host-root confidentiality, host attestation or physical power-loss evidence. No production deployment, data mutation, main merge or ordinary-host Zero arming occurred.


## Absolute frame deadline transport

A final audit found that checks surrounding a blocking recv do not force an idle channel to notice expiry. Production now calls arcum_channel_socket_recv_until. Its poll + MSG_DONTWAIT reader applies one absolute CLOCK_MONOTONIC deadline across the encrypted header and body, recalculating remaining time after EINTR and partial reads. An idle connection is polled until the lease expires; a deliberately fragmented frame cannot reset the deadline. On expiry/truncation/tamper, the channel keys/counters are cleared and the broker fail-closes. The actual AF_UNIX socket test verifies valid-before-deadline, expired-idle and partial-frame timeout cases.


## CP-054 follow-up — manual teardown of a known descendant

The subsequent CP-054 guest keeps a workload running through expiry, proves it remains responsive and spawn-denied, then confirms the exact owner can SIGKILL the known workload PID and the supervisor reaps it. The owner also terminates the live expired supervisor. This passed 3/3 fresh QEMU boots. It is not automatic PID discovery or group reaping; see docs/CP-054-OWNER-DESCENDANT-TEARDOWN.md and the CP-054 evidence directory.
