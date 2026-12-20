# CP-054 — exact-owner teardown of known expired descendants

Date: 2026-12-20
Branch: work/zh050-lock-witness-authority
Parent: CP-053 / f78597ea018ffe53606194d326a673f731e12949

## Result

Extended the production BPF TASK_STORAGE lease-expiry guest to keep an admitted workload child alive across the supervisor's 2-second test deadline.

After expiry, the test proves:
1. The existing workload responds to a liveness ping; fixed expiry does not silently kill already-admitted work.
2. The workload still cannot create a nested task.
3. The expired supervisor cannot create a new child.
4. The exact enrolled owner sends SIGKILL to the known workload PID; the existing task_kill hook permits it and the supervisor successfully waitpid-reaps the child.
5. The exact owner sends SIGKILL to the still-live expired supervisor and verifies WIFSIGNALED/SIGKILL.

**QEMU acceptance: 3/3 fresh AArch64 TCG boots passed.** The runner now requires ZH054_OWNER_DESCENDANT_TEARDOWN_PASS in addition to the CP-053 lease-expiry marker. A run cannot pass by exercising only deny-new-task.

Validation: 3/3 fresh AArch64 QEMU TCG boots; full portable suite; native AArch64 all target; x86-64 compile-only all target; production BPF custody checker and runner syntax all passed. Evidence: zero-core/tests/results/zh054-owner-descendant-teardown-20261220/final/evidence.md, with three compressed serial logs and SHA-256 hashes.

## Security boundary

This validates **manual owner teardown of a known descendant** using the pre-existing exact-owner task_kill path. It does not implement discovery/enumeration of every descendant, automatic kernel/Zero-owned group reaping at expiry, or bounded teardown under concurrent task-exit/PID-reuse races. The expired descendant remains alive until the owner explicitly targets its known PID. Automatic group discovery/reaping remains an open ZH-015 requirement.

QEMU TCG does not establish hardware isolation, host-root confidentiality, host attestation or production deployment. No deployment, main merge or ordinary-host Zero arming occurred.
