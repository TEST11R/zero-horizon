# CP-065 — pre-authorised Guardian for owner-loss and lease-expiry teardown

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Branch: work/cp065-guardian-authority-prototype
Parent: CP-064 owner-death reaper-gap qualification

## Objective

Close the specific CP-064 gap for broker-process exit and fixed lease expiry without weakening the exact owner BPF authority. The Guardian is a separate process started and authorised before ARM. It survives broker exit, watches an owner pidfd and the monotonic lease deadline, and invokes the existing bounded two-pass reaper.

## Architecture implemented

- The broker owner must be the process-leader thread. Its exact pid_tgid remains in frozen owner identity slot 0; the process pidfd exported to Guardian is opened from that same TGID.
- The broker starts the Guardian through exec, not as a fork-only code path. The worker closes inherited descriptors, installs its own pidfd/signal-zero blindfold and reports its exact pid_tgid before receiving authority.
- Before ARM, arcum_seal_register_guardian_pidfd() validates the Guardian pidfd and single-thread pid_tgid, records a dedicated TASK_STORAGE role, adds the Guardian to the protected-PID map, and places its exact pid_tgid in frozen identity slot 1. It is not a supervisor, has zero spawn permit and uses UINT32_MAX as its inventory slot.
- ARM preflight verifies the Guardian pidfd, protected-PID entry and full TASK_STORAGE group/generation/role/lifecycle before freezing the maps and setting SEALED.
- The owner passes only the owner pidfd and five pre-opened reaper descriptors over a Unix SOCK_SEQPACKET/SCM_RIGHTS handoff: revoke link, iterator/kill link, reaper stats map, admission-state map and sealed-state map. The worker receives descriptors with close-on-exec, verifies the envelope, attaches them and acknowledges readiness before ARM.
- The BPF command hook retains the full owner command path only for the exact owner pid_tgid. The Guardian is admitted for only BPF_MAP_LOOKUP_ELEM and BPF_ITER_CREATE, after a separate exact pid_tgid lookup of identity slot 1. Mutating/link/load/attach commands remain denied to both; unrelated commands remain denied to the Guardian.
- The task_kill hook does not allow signals to a Guardian target. Its Guardian caller exception only permits SIGTERM/SIGKILL against a protected target whose TASK_STORAGE group ID, generation and policy match the Guardian record. The Guardian is not a member of the bounded kill inventory.
- arcum_seal_guardian_monitor() waits for owner pidfd readability or the fixed monotonic deadline. Clock or pidfd monitoring errors force immediate revoke. The Guardian retries partial reaper results and transient errors while admission remains fail-closed; an early EAGAIN from a deadline-edge wake does not become premature owner-loss teardown.

## Qualification matrix

The disposable Oracle 7.0.0-1017 AArch64 QEMU TCG guest test uses a separate exec'd Guardian and two live group members (one supervisor and one workload). It checks both trigger paths:

1. Broker owner death: the broker exits after ARM. The Guardian sees the owner pidfd become readable, closes/drains admission and executes the two-pass reaper.
2. Lease expiry: the broker stays alive. The Guardian waits for the fixed deadline and executes the expiry reaper.
3. Authority negative controls: the broker owner is denied both kill(SIGKILL) and pidfd_send_signal(SIGKILL) against the Guardian. An unrelated root process which inherited the sealed-map and reaper-link FDs is denied BPF map lookup, iterator creation and kill(SIGKILL) against the Guardian.
4. Bounded teardown: every successful trigger run reports 258 iterator callbacks, two exact group matches, two accepted SIGKILLs and zero failures; both group members are wait-reaped and the guest exits 0.

**Final result: 3/3 owner-death boots and 3/3 lease-expiry boots passed** on Oracle 7.0.0-1017 AArch64 QEMU TCG.

Across all six runs:
- The owner was denied both kill(SIGKILL) and pidfd_send_signal(SIGKILL) against the registered Guardian.
- An unrelated root process with inherited reaper FDs was denied BPF_MAP_LOOKUP_ELEM, BPF_ITER_CREATE and kill(SIGKILL) against the Guardian.
- The owner-death or lease-expiry trigger was observed as expected.
- The bounded inventory scan reported 258 iterator callbacks, two matched tasks, two accepted SIGKILLs and zero failures.
- The supervisor and workload were wait-reaped; every guest exited 0.

Evidence is stored in:
- zero-core/tests/results/cp065-guardian-owner-loss-20261220/final/owner-death/
- zero-core/tests/results/cp065-guardian-owner-loss-20261220/final/lease-expiry/

The SHA256SUMS manifest at zero-core/tests/results/cp065-guardian-owner-loss-20261220/final verified after copying raw serial logs, compressed logs, guest initramfs images and input hash files.

## Security boundary and remaining work

CP-065 closes the CP-064 broker-owner-loss and fixed-lease-expiry reaper gap for the one pre-authorised Guardian in this prototype. It does not make ZH-015 production complete.

Still open:
- Guardian crash, fatal internal fault, watchdog timeout, restart and redundant peer failover. This design currently provisions one Guardian; it does not prove recovery if that Guardian itself disappears.
- Recovery if the Guardian dies during either reaper pass, and durable reconstruction of pinned-map/link custody after process or host restart.
- A host/provider-resistant generation/replay floor. The local broker journal and process-local state are not a hostile-host anti-rollback anchor.
- Power-loss/reboot, native x86 hardware/KVM and production Firecracker/jailer/attestation qualification, broad kernel/distro matrix and independent kernel/BPF/LSM review.
- Broader task exit/reap/task_free, TID/thread, nested PID namespaces, clone3 and high-fan-in lifecycle variants.

No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.
