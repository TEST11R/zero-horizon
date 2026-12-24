CP167 — Owner-mediated measured workload dispatch
Date: 2026-12-23/24
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Scope: authenticated SPAWN/STOP/QUERY, owner-thread task signal mediation,
signed-manifest index mapping, and AArch64 disposable guest acceptance.

Implemented:
- Bounded private supervisor protocol: sequence-bound SPAWN/STOP/QUERY/QUIT.
- Authenticated broker commands: APP_SPAWN index=N, APP_STOP task=N,
  APP_QUERY task=N. No arbitrary paths, argv/envp, shell strings or PIDs.
- Verified signed manifest output exposes the exact parsed catalog to the
  broker only after signature, FS-verity, enrollment and sealed snapshot all
  succeed. Broker maps the actual signed manifest indexes of app entries;
  supervisor index is not dispatchable regardless of ordering.
- Supervisor re-parses the sealed signed catalog, accepts only /arcum/apps
  records and the exact measured supervisor entry, then launches measured
  images by manifest index through kernel-admitted groups.
- Freeze and release revalidate the supervisor and workload pidfd receipts
  through the original Zero Core owner thread before app code is released.
- QUERY observes retained pidfds. STOP and abort route TERM/KILL through a
  v3 pidfd RPC to the original seal-owner thread. The owner revalidates the
  exact workload receipt and sends the signal; the supervisor cannot directly
  signal protected workload tasks.

Validation:
- Native lifecycle suite: PASS (legacy/prototype cases and kernel-first
  behavior where a positive FS-verity fixture is supplied).
- Owner-thread pidfd RPC suite: PASS, including real SIGTERM delivered by the
  original owner callback.
- Supervisor protocol unit test: PASS.
- Signed executable manifest test: PASS (Ed25519 owner signature, tamper,
  key substitution, path grammar and openat2 symlink/magic-link rejection).
- Nine changed translation units passed GCC -fanalyzer with -Werror.
- Owner RPC + supervisor protocol repeat tests: 10/10 each.
- Production broker disposable AArch64 QEMU: standard ordering 3/3.
  Every run verifies app SPAWN, live QUERY, owner-mediated pidfd STOP,
  stopped QUERY, and supervisor non-dispatchability.
- Additional QEMU supervisor-first catalog-order run: PASS. The app is at
  manifest index 1, launches successfully, and supervisor index 0 is denied.
- Authenticated PUT/GET/LOCK, data-key wipe and Guardian supervisor reaping
  remain included in the end-to-end fixture.

Evidence groups:
- standard-order-3x: final three-run AArch64 QEMU serial logs.
- supervisor-first-order: QEMU serial log for arbitrary manifest ordering.
- Input hashes retained from the QEMU runner. Rootfs/kernel images and
  temporary loopback disks are intentionally not bundled.

Boundary:
This closes the supervisor dispatcher slice in disposable AArch64 QEMU only.
It is not native KVM/Firecracker/jailer or physical TPM/rollback qualification.
Mini Horizon provider registration/discovery, Arcum Auth policy enforcement,
AMF/ANP route selection, Terminal V4 application enrollment and remote
operation pilot remain to be integrated. Independent security review,
hardware rollback/power-loss testing and signed install/upgrade/release ops
remain open. Overall Zero Horizon remains PARTIAL.
