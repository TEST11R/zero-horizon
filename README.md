# Arcum Zero

**Mission:** Build a software-only, cryptographically protected execution environment (prefer Firecracker microVM + jailer) on a stock Ubuntu/Debian KVM VPS such that a live root user on the same kernel (arriving after arming, without the owner's key) cannot read, inspect, enumerate, or control anything inside it.

This is a same-kernel design. It does **not** claim protection against a kernel exploit, the VPS provider/hypervisor, snapshots, console access, pre-arming compromise, or pure denial of service (stop/freeze/starve). Those remain explicit residuals.

Hardware confidential computing (SEV-SNP, TDX, etc.) is out of scope for the current investigation. We do not have the hardware and are not designing around it.

## Project Record

Every project update must maintain exactly these two top-level tracking points. Keep them current. Proposed methods never count as tested methods.

### 1. Checkpoint

Durable record of project state and decisions.

For each checkpoint record:
- **Date and revision**
- **Current stage:** planned / in progress / implemented / validated / blocked / deferred
- **Completed:** concrete deliverables that exist in the repository
- **Outstanding:** next work, dependencies, blockers
- **Decisions and rationale:** selected architecture, rejected alternatives, and why
- **Risks and residuals:** assumptions, known limitations, unresolved threats
- **Next checkpoint:** measurable acceptance criteria

Do not mark a design or component complete merely because it has been proposed or documented.

### 2. Tryouts (Tested Methods and Results)

Durable evidence ledger of methods actually attempted. Not a list of ideas.

For every tryout record:
- **ID and date**
- **Target:** VPS provider/type, OS and kernel version, virtualization mode, relevant configuration
- **Threat/action tested:** exact adversary capability and operation
- **Method:** implementation, command, configuration, or harness revision
- **Expected result**
- **Observed result:** exact outcome, exit status, logs, reproducible evidence
- **Verdict:** PASS / FAIL / PARTIAL / BLOCKED / NOT RUN
- **Interpretation:** what the result proves and, equally importantly, what it does not prove
- **Residual risk / follow-up**
- **Evidence:** links to artifacts, reports, CI runs, or commits

Distinguish a successful test execution from a successful security result. A test that could not run is BLOCKED or NOT RUN, never PASS. Never fabricate results or generalize a single VPS result to all providers or kernels.

## Initial Checkpoint — Project Established

- **Stage:** Architecture and feasibility investigation (software-only).
- **Scope:** Object-centric enforcement, AppArmor tracee-side ptrace, self-sealing BPF LSM, in-guest FDE + owner-controlled key broker, ordered arming + sealing, live-root red-team harness, fail-closed recovery.
- **Outstanding:** Platform gate tests on real Ubuntu 22.04/24.04 and Debian 12; AppArmor tracee-side ptrace PoC; BPF LSM sealing prototype; encrypted guest + key broker; red-team harness in CI.
- **Security boundary:** Kernel compromise, provider hypervisor, snapshots/console, pre-arming compromise, and DoS remain explicit limitations. No hardware confidential computing path is in scope.
- **Key decisions:** Prefer Firecracker + jailer (inward control only). Object-centric denial over subject-centric. Valuable data only as ciphertext on host-visible objects. Seal policy after arming. Measurement of sealed state before key release is desirable.

## Initial Tryouts — Evidence Status

No technical tryouts have yet been recorded. This means **NOT RUN / no evidence recorded**, not that any method has passed or failed.

Create the first entry only after an experiment is actually executed and its evidence is captured.

## Engineering Rules (software-only)

1. Object-centric enforcement: deny anything touching Arcum objects unless the caller is Arcum. Map every protected asset to its access paths and controls.
2. Valuable host-visible persistent data only as ciphertext. Explicitly account for any plaintext that must exist during execution.
3. Seal security policy after arming and test the sealing boundary from a live root shell. Any success is a hard failure.
4. Bind owner key release to an authenticated, pinned-key channel terminating inside the protected broker. Prefer a signed measurement of the sealed state before releasing the key.
5. Fail closed: any self-check failure zeroes keys and halts the guest. Separate integrity failures from availability failures.
6. Firecracker must be started via jailer (or equivalent) as an unprivileged process with private namespaces, seccomp, and Landlock. These remain inward controls only.
7. Maintain reproducible builds, signed artifacts, and an auditable decision/evidence history.
8. Never claim invisibility to a compromised kernel or provider, resistance to stop/freeze/starvation, that namespaces/hidepid/keyctl/memfd_secret alone stop root, or that attestation proves the host is honest.

## Red-team baseline (must stay green after every kernel/package update)

From a live root shell after arming, the following must be denied or produce only ciphertext / residual metadata:

- ptrace / gdb / strace / /proc/PID/{mem,maps,environ,stack,ns}
- process_vm_readv / pidfd_getfd
- kill / cgroup.kill / cgroup.freeze (or heartbeat + key wipe if externally starved)
- module load / kexec / lockdown downgrade
- /dev/mem / kcore / kprobes / bpftrace
- bpftool detach / pin removal / mount over bpffs
- AppArmor teardown / policy replacement
- Reading VM image, config, or /dev/mapper plaintext
- Core dumps
- systemd-run / cron / docker-libvirt-snapd re-escalation
- Reading secrets from journald / dmesg / audit
- Binary swap on disk (detected by self-check)

Any pass-through by root is recorded as residual, not hidden.
