# Zero-Horizon Checkpoint — ZH-CP-054

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: integration/mini-horizon-v2-import
Active work branch: work/zh050-lock-witness-authority
Prior validated checkpoint: CP-053

CP-054 extends the CP-053 supervisor-expiry guest with an already-running workload:
- The workload remains responsive after the supervisor's fixed deadline.
- Its nested task creation remains denied, and the expired supervisor cannot create another child.
- The exact enrolled owner SIGKILLs the known workload PID; task_kill permits it and the supervisor reaps it.
- The exact owner also SIGKILLs the still-live expired supervisor.
- Runner requires the dedicated ZH054_OWNER_DESCENDANT_TEARDOWN_PASS marker.
- Three fresh AArch64 QEMU TCG boots passed. Portable suite and native AArch64 build passed; x86-64 cross-compile passed (compile-only). BPF source-custody checker and runner shell syntax passed. Compressed serial evidence and SHA-256 inventory: zero-core/tests/results/zh054-owner-descendant-teardown-20261220/final/evidence.md.

CP-054 proves manual owner teardown for a known PID, not automatic descendant enumeration or group reaping. Already-admitted descendants remain alive after expiry until explicitly targeted. Automatic bounded discovery/reaping, task-exit/PID-reuse race handling, and a Zero-owned drain protocol remain open. ZH-015 remains PARTIAL.

CP-053 fixed expiry/deny-new-task and absolute-deadline broker receive remain in place. QEMU TCG is not hardware isolation, host-root confidentiality or production deployment. ZH-008 remains BLOCKED; ZH-004 remains BLOCKED; ADR-0001 remains PROPOSED. No main merge, deployment, data mutation or ordinary-host Zero arming occurred.

See history/ZH-CP-054-2026-12-20.md, docs/CP-053-SUPERVISOR-LEASE-EXPIRY.md and docs/CP-054-OWNER-DESCENDANT-TEARDOWN.md.
