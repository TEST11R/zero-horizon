# CP-054 — exact-owner teardown of known expired descendant

Date: 2026-12-20
Host: era, AArch64, Linux 7.0.0-1017-oracle
Branch: work/zh050-lock-witness-authority
Parent: CP-053 / f78597ea018ffe53606194d326a673f731e12949

The CP-053 lease-expiry guest now keeps one admitted workload child alive across the supervisor's 2-second test deadline. After expiry:
1. The existing child answers a liveness ping, confirming expiry does not silently kill already-admitted tasks.
2. The child remains unable to create a nested task.
3. The expired supervisor's attempt to create a new child is denied by the BPF task_alloc hook.
4. The exact enrolled owner sends SIGKILL to the known workload PID; task_kill permits it and the supervisor successfully waitpid-reaps the child.
5. The exact owner then SIGKILLs the still-live expired supervisor and verifies WIFSIGNALED/SIGKILL.

Acceptance result: **3/3 fresh AArch64 QEMU TCG boots passed**. The runner now requires ZH054_OWNER_DESCENDANT_TEARDOWN_PASS in addition to the CP-053 lease-expiry marker, so a run cannot pass by exercising only deny-new-task.

This qualifies manual owner teardown of a known descendant using the existing exact-owner task_kill path. It does NOT discover every descendant, automatically enumerate a protected group, run a kernel/Zero-owned reaper at expiry, or prove teardown under concurrent task-exit/PID-reuse races. Automatic bounded group discovery/reaping remains open. QEMU TCG is not host-root-resistant hardware isolation or a production deployment.

## Compressed serial evidence SHA-256

3a58f2108fcddf4134f65bc01343bd4f1b83cd1531ac244568c91bb5dd068faa  lease-expiry-run-1/serial.log.gz
7b51d5684d08eeec9322e1a150ced08679cfc49756362f5f2b10ad67d7ed0d12  lease-expiry-run-2/serial.log.gz
43574ed6292ae9348fd61dfcd1bc760a34f1678480a958398e7655d916aa03fa  lease-expiry-run-3/serial.log.gz
