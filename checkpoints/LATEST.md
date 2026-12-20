# Zero-Horizon Checkpoint — ZH-CP-055

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: integration/mini-horizon-v2-import
Active work branch: work/zh050-lock-witness-authority
Prior checkpoint: CP-054 / 7ace6eef914cfd36932ca9bfef2387248add95d3

CP-055 adds automatic two-pass BPF task-iterator revocation:
- First pass finds matching supervisor TASK_STORAGE records for the exact group ID, generation and policy and marks their lifecycle REVOKED. The existing task_alloc admission hook requires ACTIVE lifecycle.
- Second pass discovers matching supervisor/workload records, obtains a stable task_struct reference, sends SIGKILL and releases the reference. This avoids numeric PID reuse retargeting.
- Fixed-deadline expiry and authenticated LOCK/channel close invoke the owner-only group reaper. Reaper failure uses halt_now to cleanse secrets and stop the broker.
- If the broker itself is an enrolled supervisor, the iterator does not signal the broker; the broker retires only after the final group audit. LOCK key wipe and GATED receipt precede this retirement.
- Seccomp permits only BPF_MAP_LOOKUP_ELEM and BPF_ITER_CREATE; the BPF LSM command gate independently requires the exact owner pid_tgid. Inherited foreign-link cleanup now allows 64 FDs for the extra pinned iterator links.

Validation:
- AArch64 QEMU TCG BPF matrix: full-seal-init 3/3; arm-success 3/3; lease-expiry/group teardown 3/3.
- Signed-manifest broker/owner LOCK E2E: 3/3; same-channel post-LOCK denial, owner-session revocation, group-revoke audit and broker self-retirement verified.
- Native AArch64 build, portable tests, x86-64 compile-only build, BPF source-custody checker, runner shell syntax and git diff --check passed before the final secret-wipe ordering hardening; final revalidation is required before publication.
- Compressed serial logs, test input SHA inventories and evidence SHA-256 list: zero-core/tests/results/zh055-automatic-group-teardown-20261220/final/.

Limitations: iterator scans the full task list twice and is O(system task count), not a bounded group-index reaper. No in-flight task_alloc drain barrier: a fork that passed ACTIVE before revocation can race the kill pass. Generic descendant wait/reap and task_free/exit/PID/TID/namespace/high-fan-in races remain unqualified. No lease renewal. QEMU TCG is not native hardware, normal production outer runtime, host-root confidentiality, provider anti-rollback, physical power-loss or host attestation. Independent kernel/BPF review remains required.

ZH-015 remains PARTIAL. ZH-004 remains BLOCKED. ZH-008 remains BLOCKED. ADR-0001 remains PROPOSED. No main merge, deployment, data mutation or ordinary-host Zero arming occurred.

See history/ZH-CP-055-2026-12-20.md, docs/CP-055-AUTOMATIC-GROUP-TEARDOWN.md, docs/CP-054-OWNER-DESCENDANT-TEARDOWN.md and docs/CP-053-SUPERVISOR-LEASE-EXPIRY.md.
