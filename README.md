# Arcum Zero

**Mission:** Build a cryptographically protected execution environment that minimizes and, where the architecture permits, removes trust in an untrusted host administrator.

Arcum Zero investigates software-enforced isolation, trust inversion, cryptographic authority, confidential computing, and independently verifiable security evidence.

Security claims must always identify the attacker capability, enforcement boundary, test evidence, and residual limitations. A same-kernel software-only design must never be described as protection against kernel compromise or the VPS provider/hypervisor.

## Project Record

Every project update must maintain exactly these two top-level tracking points. Keep them current as implementation and evidence evolve.

### 1. Checkpoint

A durable record of project state and decisions.

For each checkpoint, record:
- **Date and revision:** date, commit or release identifier.
- **Current stage:** planned, in progress, implemented, validated, blocked, or deferred.
- **Completed:** concrete deliverables that exist in the repository.
- **Outstanding:** next work, dependencies, and blockers.
- **Decisions and rationale:** selected architecture, rejected alternatives, and why.
- **Risks and residuals:** assumptions, unsupported platforms, known limitations, and unresolved threats.
- **Next checkpoint:** measurable acceptance criteria.

Do not mark a design or component complete merely because it has been proposed or documented.

### 2. Tryouts (Tested Methods and Results)

A durable evidence ledger of methods actually attempted. This is not a list of ideas or planned experiments.

For every tryout, record:
- **ID and date**
- **Target:** hardware, VPS provider/type, OS and kernel version, virtualization mode, and relevant configuration.
- **Threat/action tested:** exact adversary capability and operation attempted.
- **Method:** implementation, command, configuration, or test harness revision.
- **Expected result**
- **Observed result:** exact outcome, exit status, relevant logs, and reproducible evidence.
- **Verdict:** PASS, FAIL, PARTIAL, BLOCKED, or NOT RUN.
- **Interpretation:** what the result proves and, equally importantly, what it does not prove.
- **Residual risk / follow-up:** bypasses not tested, limitations, and next experiment.
- **Evidence:** links to test artifacts, reports, CI runs, or commits where available.

Use separate entries for separate methods and test cases. Distinguish a successful test execution from a successful security result. A test that could not run is BLOCKED or NOT RUN, never PASS.

Never fabricate test results, claim an unperformed experiment succeeded, or generalize a single VPS result to all providers or kernels.

## Initial Checkpoint — Project Established

- **Stage:** Architecture and feasibility investigation.
- **Scope:** Evaluate software-only protection, trusted-host inversion, cryptographic capability authorization, confidential computing, independent verification, and fail-closed recovery.
- **Outstanding:** Platform gate tests; AppArmor tracee-side ptrace experiments; BPF LSM enforcement and sealing prototype; encrypted guest storage and owner-controlled key broker; live-root red-team harness; independent audit/Witness design; SEV-SNP and TDX feasibility.
- **Security boundary:** Kernel compromise, provider hypervisor access, provider snapshots/console, pre-arming compromise, and denial of service remain explicit limitations unless a separately evidenced architecture changes the applicable trust boundary.

## Initial Tryouts — Evidence Status

No technical tryouts have yet been recorded in this repository. This means **NOT RUN / no evidence recorded**, not that any method has passed or failed.

Create the first entry only after an experiment is actually executed and its evidence is captured.

## Engineering Rules

1. Prefer object-centric enforcement and map every protected asset to its access paths and controls.
2. Keep valuable host-visible persistent data encrypted; explicitly account for plaintext needed during execution.
3. Seal security policy after arming and test the sealing boundary adversarially.
4. Bind owner key release to authenticated authorization and, where available, verified hardware attestation.
5. Separate integrity failures from availability failures; define safe recovery and key-destruction behavior precisely.
6. Maintain reproducible builds, signed artifacts, regression tests, and an auditable decision/evidence history.
7. Never claim invisibility to a compromised kernel or provider, resistance to stop/freeze/starvation, or that attestation proves the host is honest.
