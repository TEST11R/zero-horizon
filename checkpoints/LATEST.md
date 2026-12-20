# Zero-Horizon Checkpoint — ZH-CP-053

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: integration/mini-horizon-v2-import
Active work branch: work/zh050-lock-witness-authority
Prior validated checkpoint: CP-052

CP-053 implements fixed supervisor lease expiry and deadline-bound task admission:
- Owner-signed supervisor session transcript v2 binds a fixed 24-hour TTL. Broker derives overflow-checked CLOCK_MONOTONIC expiry only after signature verification.
- BTF TASK_STORAGE record is 48 bytes with inherited lease_expires_ns. Sleepable BPF task_alloc hook calls bpf_ktime_get_ns(), rejects now >= expiry, refreshes TASK_STORAGE after helper pointer invalidation, rechecks exact expiry and carries it into descendants.
- Broker checks the lease before/after commands and uses arcum_channel_socket_recv_until so idle and fragmented encrypted frames cannot block beyond the absolute lease deadline. Expiry is fail-closed and wipes the held key.
- Supervisor lease/handshake exact-deadline tests, channel absolute-frame-deadline tests, test-portable and BPF source-custody checker all pass.

Final QEMU evidence on AArch64 Oracle 7.0.0-1017:
- Production BPF guest: 9/9 fresh boots (full seal-init 3/3, arm-success 3/3, lease-expiry 3/3).
- Signed-manifest production broker/owner guest: 3/3 fresh boots; every run also passed CP-051 same-channel-after-LOCK PUT denial and ended state=GATED, seal=sealed, key_held=0.
- Retained serial logs and SHA-256 evidence: zero-core/tests/results/zh053-supervisor-lease-expiry-20261220/evidence.md.

Important limitation: CP-053 denies new descendants after expiry; it does not proactively kill/reap already-running descendants and does not implement lease renewal or dynamic TASK_STORAGE revocation. ZH-015 remains PARTIAL. ZH-008 remains BLOCKED pending canonical SSDB Batch-402 review/merge and production V2 publisher custody. ZH-004 remains BLOCKED; ADR-0001 remains PROPOSED.

No main merge, deployment, service installation, production data mutation or ordinary-host Zero arming occurred. See history/ZH-CP-053-2026-12-20.md and docs/CP-053-SUPERVISOR-LEASE-EXPIRY.md.
