# CP167 — owner-mediated measured workload dispatch

Date: 2026-12-23/24
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Prerequisites: CP161–CP166 kernel-first dedicated supervisor bridge.

**Import/revalidation note (2026-12-26, AI work, NOT RELEASE):** this document and the CP161–CP167 text source were reconciled from `origin/grok/cp167-source-import-20261224` (HEAD `c579f0b8a1842f7c38dbdefb58b0436822920194`), whose 80 text files match era commit `0fba671e14747031b436fa2363e62b7634a305f7`. The 16 compressed historical QEMU serial logs omitted from the text-only GitHub export were recovered from the preserved era evidence checkout into this workspace. The CP161–CP166 ledger verifies 23/23 entries; the CP167 ledger verifies 44/44 source/evidence entries. Local Zero Core build/portable, dispatch-protocol, lease-handshake and lifecycle/RPC tests were rerun and passed. Historical QEMU logs were hash-checked and marker-inspected, not freshly recaptured in this batch.

## Scope closed

CP167 turns the dedicated supervisor's retained kernel-admitted group into a
bounded measured workload dispatcher. The authenticated broker channel exposes
only:

- APP_SPAWN index=N
- APP_QUERY task=N
- APP_STOP task=N

The supervisor's private AF_UNIX/SOCK_SEQPACKET protocol is versioned,
strictly sequenced and bounded. It accepts only a manifest index or opaque
task handle; it accepts no executable pathname, shell command, argv/envp or
caller-provided PID. The in-memory task table is capped at 16 entries.

## Manifest selection and executable admission

The manifest enrollment API can return the exact parsed document that passed
owner-signature verification, per-entry FS-verity measurement, map enrollment
and sealed-memfd snapshot creation. The broker builds a dispatchable-index
table from those exact signed entries. Application indexes are therefore tied
to the real manifest positions; the measured supervisor entry is excluded
even when it appears before or between app entries.

The supervisor receives the sealed document and the exact supervisor image
path/digest used for its measured boot. Post-ARM it verifies the sealed
snapshot envelope and canonical body without loading crypto or reading
untrusted external files, then allows only entries beneath /arcum/apps plus
the one exact measured supervisor record. The broker checks the selected
index against its verified app-index table, while the supervisor independently
checks the selected record's path before opening it.

Each app is started from its original FS-verity-measured executable FD through
the kernel-admitted lifecycle API. The supervisor revalidates its lease before
fork; the workload is created with clone3(CLONE_PIDFD); the owner thread
validates the kernel TASK_STORAGE/inventory receipt and measured-executable
identity; the group is frozen and revalidated; only then is the app gate
released. QUERY observes the retained pidfd and reports RUNNING, EXITED or
STOPPED. The bounded task table is not a replacement for app-level readiness
or service health checks.

## Owner-mediated stop authority

The Zero seal intentionally denies direct signals from the supervisor to
protected workload tasks. CP167 preserves that rule. Admission RPC v3 adds a
workload signal operation carrying exactly one retained pidfd and the full
workload identity receipt. Only SIGTERM and SIGKILL are accepted. The original
seal-owner thread revalidates the TASK_STORAGE/inventory/lease/allow-map
receipt immediately before pidfd_send_signal. Kernel-admitted lifecycle
shutdown and abort use this callback; legacy prototype groups retain their
local pidfd behavior.

AppArmor allows only TERM/KILL send/receive between tasks in the same confined
arcum-broker profile. The BPF task_kill owner-only policy remains the final
signal authority. No direct signal bypass was added.

## Additional integration hardening

The workload launch path required a few narrow policy corrections discovered
by the real guest:
- Landlock permits read-only owner pidfd fdinfo lookups and the exact
  /dev/null and /proc/self/fd bootstrap paths needed before the child installs
  its own tighter measured-executable rules.
- The supervisor receives read/execute access only under the immutable app
  bundle. Same-profile TERM/KILL is limited by AppArmor and remains subject to
  BPF owner authorization.
- inode_getattr BPF denial is scoped to bpffs metadata rather than suppressing
  ordinary filesystem fstat needed for FS-verity workload identity.

## Verification

- Native Zero process-lifecycle suite passed.
- Kernel admission RPC tests passed, including an actual SIGTERM delivered
  through the original owner-thread callback.
- Signed executable manifest tests passed: Ed25519 verification, tampering,
  key substitution, path grammar and symlink/magic-link rejection.
- Supervisor dispatch protocol tests passed: sequence/replay, operation
  grammar, manifest-index range and opaque task handles.
- Owner RPC and dispatch protocol repeat tests passed 10/10 each.
- Nine changed C translation units passed GCC -fanalyzer with -Werror.
- Disposable AArch64 QEMU standard manifest order passed 3/3. Each run proved
  measured app SPAWN, live QUERY, owner-mediated pidfd STOP, stopped QUERY and
  supervisor non-dispatchability.
- A further supervisor-first signed manifest passed: app index 1 launched and
  supervisor index 0 was denied. This verifies dispatch does not assume the
  supervisor record is last.
- Existing end-to-end checks for owner authentication, PUT/GET/LOCK, channel
  denial after LOCK, data-key wipe and Guardian reaping remained green.

Compressed serial logs, build/test logs, source hashes and a SHA256SUMS ledger
are in zero-core/tests/results/cp167-owner-mediated-workload-dispatch-20261223/.
The evidence bundle contains no VM images or extracted rootfs.

## Remaining boundary

CP167 completes the bounded dispatcher and measured workload launch slice on
disposable AArch64 QEMU. It does not complete production service composition:
Mini Horizon V2 provider registration/discovery and readiness, Arcum Auth
authorization and revocation, AMF/ANP routing, and Terminal V4's first
application enrollment/remote-operation pilot still need live integration.

Native KVM and Firecracker/jailer, physical TPM anti-rollback, power-loss and
provider snapshot rollback, independent LSM/BPF/Guardian/host-root review,
signed installer/OS/app bundles, upgrade/rollback, backup/restore and
production operations remain open. Overall Zero Horizon remains PARTIAL.
