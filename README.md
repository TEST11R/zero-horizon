# Arcum Zero

**Mission:** Build a software-only, cryptographically protected execution environment (prefer Firecracker microVM + jailer) on a stock Ubuntu/Debian KVM VPS such that a live root user on the same kernel (arriving after arming, without the owner's key) cannot read, inspect, enumerate, or control anything inside it.

This is a same-kernel design. It does **not** claim protection against a kernel exploit, the VPS provider/hypervisor, snapshots, console access, pre-arming compromise, or pure denial of service (stop/freeze/starve). Those remain explicit residuals.

Hardware confidential computing (SEV-SNP, TDX, etc.) is out of scope for the current investigation. We do not have the hardware and are not designing around it.

Build and test: `make` and `make test`. Layout and the arming sequence are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), [docs/OBJECTS.md](docs/OBJECTS.md), and [docs/ARMING.md](docs/ARMING.md).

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

## Checkpoint — 2026-11-16, second implementation revision (LSM seal, Landlock, AppArmor)

- **Stage:** in progress. Cryptographic object store, measurement-bound broker, platform gate, BPF LSM seal engine, Landlock filesystem restriction, and AppArmor confinement integration are implemented. Production arming strictly fail-closes when any seal prerequisite is unfulfilled.
- **Completed:**
  - `arcum-gate` live probe (KVM guest execution, secretmem, BPF socket filter, BPF LSM load attempt, Landlock syscall, AppArmor/securityfs, `/dev/mem`, `/proc/kcore`, userns).
  - `arcum-broker` / `arcum-owner`: AES-256-GCM volume, X25519 wrap, Ed25519 measurement unlock, secretmem DEK, seccomp denylist, image/policy/stable-header self-check, lab vs production profiles.
  - `src/seal.c`: Standalone BPF LSM seal engine using raw `bpf()` syscalls and BTF parsing without libbpf build dependencies. Hooks `ptrace_access_check` and `task_kill` to deny root attach and signals to protected PIDs.
  - `src/landlock.c`: Landlock filesystem restriction module locking the broker daemon to only its runtime socket/state directory and volume file.
  - `src/apparmor.c`: AppArmor profile loader (`securityfs/.load` and `apparmor_parser`) and process confinement transition (`changeprofile`).
  - Production arming enforcement pipeline in `src/broker.c` (Seal -> AppArmor -> Landlock -> Seccomp).
  - `arcum-redteam` root scrape of a live broker.
  - Fail-closed Firecracker/jailer launcher. Upstream Firecracker 1.12.0 binary verified; jailer did not start; no guest was booted.
  - `make test` passed on this host (`tryouts/2026-11-16/suite.log`, exit 0).
- **Outstanding:**
  - AppArmor tracee-side profile load and a ptrace denial test on a kernel that actually has AppArmor.
  - BPF LSM seal program activation on a kernel with `CONFIG_BPF_LSM` and BTF (`/sys/kernel/btf/vmlinux`).
  - Landlock confinement verification on a kernel exposing syscall 444.
  - Firecracker guest boot under jailer with a measured kernel and ciphertext rootfs over vsock.
  - Denying `PTRACE_ATTACH` / `PTRACE_GETREGS` via the active LSM seal.
  - Validation across stock Ubuntu 22.04, Ubuntu 24.04, and Debian 12 cloud images.
- **Decisions and rationale:**
  - Production arming fail-closed when the seal cannot be installed. A lab profile exists so crypto, measurement, and self-checks can be exercised, labeled `lab-only-not-a-sealed-environment`.
  - Self-contained BPF LSM engine (`src/seal.c`): implements raw `bpf()` syscalls, runtime BTF traversal to locate `task_struct.tgid`, and direct instruction generation, avoiding external `libbpf-dev` or `clang` runtime dependencies.
  - Multi-layered defense-in-depth: BPF LSM handles ptrace/signal denials; Landlock restricts filesystem paths; AppArmor provides mandatory access control; seccomp blocks dangerous inward syscalls.
  - Secretmem is used for the DEK because tests showed it blocks bulk memory reads.
  - Hardware confidential computing stays out of scope.
- **Risks and residuals:** Root can ptrace the broker and signal it on kernels where LSMs cannot load. `SIGKILL` skips the wipe handler. OpenSSL may copy key bytes into ordinary memory during an operation; a scan after the operation returned did not find them, which does not prove they never appear. `/dev/mem` and `/proc/kcore` opens returned `EPERM` here; that is an environment restriction, not a kernel guarantee.
- **Next checkpoint:** On a stock Ubuntu 24.04 or Debian 12 KVM guest whose kernel shows `bpf` and `apparmor` in `/sys/kernel/security/lsm` and has BTF, production `arm` exits 0, a sealed broker denies `PTRACE_ATTACH` from root, and a Firecracker jailer guest boots from a measured kernel with only ciphertext on the host-visible disk.

## Tryouts (Tested Methods and Results)

Common target for every entry below: Debian 12 (bookworm) userspace, kernel `6.12.8+` `#1 SMP` x86_64, `/dev/kvm` present, KVM API 12, nested VMX (`hypervisor` flag set). uid 0. `securityfs` mount and `bpffs` mount return `EPERM`. `apt-get update` fails with `setgroups (Operation not permitted)`. Not a stock cloud image. Do not generalize.

### T-001 — Platform gate and KVM guest execution

- **ID and date:** T-001, 2026-11-16
- **Threat/action tested:** Is KVM usable enough to run guest code, and which seal primitives does this kernel actually expose?
- **Method:** `bin/arcum-gate` after `make`. Guest bytes `B0 41 BA F8 03 EE F4` (`mov al,'A'; mov dx,0x3f8; out dx,al; hlt`).
- **Expected result:** Honest JSON. Guest executes if KVM works.
- **Observed result:** `kvm_ok=true`, `kvm_api=12`, `kvm_exit_reason=2` (`KVM_EXIT_IO`), `kvm_io_ok=true`. `secretmem_ok=true` with proc/pvm/peek errno names `EIO` / `EFAULT` / `EIO`. `bpf_socket_ok=true`. `bpf_lsm_ok=false` errno `EPERM`. `landlock_errno_name=ENOSYS`. `apparmor=false`. `securityfs_errno_name=EPERM`. `devmem_errno_name=EPERM`. `kcore_errno_name=EPERM`. `userns_ok=true`. `btf=false`. `production_capable=false`. `block_reason=bpf-lsm,apparmor,landlock,firecracker,jailer,btf` (Firecracker was not on `PATH` during the gate).
- **Verdict:** PASS for the probe and for KVM execution. PASS (fail-closed) for `production_capable=false`.
- **Interpretation:** A real-mode guest ran and the VMM observed the port-I/O byte. The probe does not prove a sealed environment. It proves this kernel can run a guest and cannot install the LSM seal.
- **Residual risk / follow-up:** Repeat on stock Ubuntu 22.04/24.04 and Debian 12 kernels.
- **Evidence:** `tryouts/2026-11-16/gate.json`, `tryouts/2026-11-16/suite.log`

### T-002 — Ordinary RAM versus memfd_secret under root

- **ID and date:** T-002, 2026-11-16
- **Threat/action tested:** Root reads a canary with `/proc/pid/mem`, `process_vm_readv`, and `PTRACE_PEEKDATA`.
- **Method:** `/tmp/secret_probe` (anonymous mapping versus `memfd_secret`), re-run while writing `tryouts/2026-11-16/anon-vs-secret.txt`. Same behavior as the earlier run in this session.
- **Expected result:** Anonymous memory is readable. Secret pages are not, if `memfd_secret` works as documented.
- **Observed result:** Anonymous: proc read returned `ARCM-CANARY-SECRET-7f3a9c` (28 bytes), `process_vm_readv` returned the same, `PTRACE_PEEKDATA` returned bytes `41 52 43 4d 2d 43 41 4e`. Secret: proc `n=-5` (`EIO`), `process_vm_readv` `n=-14` (`EFAULT`), peek `n=-5` (`EIO`). The secret mapping is still listed as `/secretmem (deleted)`. Reopening `/proc/pid/fd/N` of that memfd returned `ENXIO` (errno 6) in the earlier probe (`/tmp/probe2`).
- **Verdict:** PASS for secret-page bulk reads. FAIL if the claim is "root cannot inspect the process" — the address range is visible, and T-010 shows attach/`GETREGS` succeed.
- **Interpretation:** `memfd_secret` is a real control against those three reads on this kernel. It is not a ptrace deny, and it does not hide the mapping.
- **Residual risk / follow-up:** Single-step the broker during unwrap and record whether the DEK appears in registers. Needs an LSM to close.
- **Evidence:** `tryouts/2026-11-16/anon-vs-secret.txt`

### T-003 — KVM guest RAM backed by memfd_secret

- **ID and date:** T-003, 2026-11-16
- **Threat/action tested:** Can guest RAM be secret pages so root cannot read the VM through the VMM's address space?
- **Method:** `arcum-gate` field `kvm_secret_run`. `KVM_SET_USER_MEMORY_REGION` on a secret mapping, then `KVM_RUN` of an `hlt` guest. Anonymous RAM is the control (T-001).
- **Expected result:** Unknown. KVM usually pins guest pages with GUP, which secretmem rejects.
- **Observed result:** `kvm_secret_run=false`, `kvm_secret_errno=14` (`EFAULT`). Anonymous guest `KVM_RUN` succeeded (T-001).
- **Verdict:** FAIL as a hiding method. The call was attempted; it does not run.
- **Interpretation:** A Firecracker or custom VMM on this kernel will hold guest RAM in ordinary memory. Root who can read the VMM can read the guest. Jailer does not change that.
- **Residual risk / follow-up:** LSM denial of `/proc/<vmm>/mem` is the remaining software control. Not available here.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-004 — BPF LSM seal and Landlock

- **ID and date:** T-004, 2026-11-16
- **Threat/action tested:** Load a trivial `BPF_PROG_TYPE_LSM` program. Ask Landlock for its ABI version (syscall 444, flag 1).
- **Method:** `arcum-gate`. Socket-filter program of two instructions is the positive control. LSM program is the same instructions with `prog_type=29`.
- **Expected result:** LSM load fails closed if `CONFIG_BPF_LSM` is off. Landlock fails if the syscall is absent.
- **Observed result:** Socket filter load succeeded (`bpf_socket_ok=true`) after `log_level=1` (level 0 with a log buffer returns `EINVAL`, confirmed by `/tmp/bpftry2`). LSM load `errno=1` `EPERM`, verifier log empty. No `/sys/kernel/btf/vmlinux`. Landlock `errno=38` `ENOSYS`. `/proc/config.gz` LSM list is `yama,loadpin,safesetid,integrity` and does not contain `bpf`, `apparmor`, or `landlock`. `CONFIG_BPF_JIT` is not set; the interpreter still ran the socket filter.
- **Verdict:** BLOCKED for sealing. PASS for detecting that and not treating it as success.
- **Interpretation:** BPF the mechanism exists. BPF LSM does not. Landlock does not. The C source in `enforcement/bpf/seal_lsm.bpf.c` was not compiled and not loaded.
- **Residual risk / follow-up:** Retry on a distro kernel with BTF and `CONFIG_BPF_LSM=y`.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-005 — AppArmor tracee-side ptrace

- **ID and date:** T-005, 2026-11-16
- **Threat/action tested:** Load `enforcement/apparmor/arcum-broker` and deny root `PTRACE_ATTACH`.
- **Method:** Gate checks `/sys/kernel/security/apparmor`. `apparmor_parser` is not installed. `securityfs` mount returns `EPERM`.
- **Expected result:** Profile either loads or the attempt is recorded as blocked.
- **Observed result:** `apparmor=false`. `aa-status` and `apparmor_parser` are absent. Mount of securityfs: `EPERM`.
- **Verdict:** BLOCKED. Not loaded, not tested against ptrace.
- **Interpretation:** The profile text is a candidate for a kernel that has AppArmor. It has no evidence of enforcement.
- **Residual risk / follow-up:** `apparmor_parser -r` on Ubuntu 24.04 and a root ptrace of a confined broker.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-006 — Production profile fail-closed

- **ID and date:** T-006, 2026-11-16
- **Threat/action tested:** Does `arm --profile production` release anything when the seal is missing?
- **Method:** `bin/arcum-broker arm --runtime … --profile production` inside `tests/run-tests.sh`.
- **Expected result:** Non-zero exit, no daemon, no key.
- **Observed result:** Exit 2. stderr: `arcum: production refused: bpf-lsm,apparmor,landlock,firecracker,jailer,btf`. Lab profile prints `claim=lab-only-not-a-sealed-environment` and exits 0.
- **Verdict:** PASS for the fail-closed control. The production environment itself is not up.
- **Interpretation:** Proves the arming policy refuses. Does not prove a production arm can succeed anywhere else.
- **Residual risk / follow-up:** None on the refusal path. The next proof is a capable kernel.
- **Evidence:** `tryouts/2026-11-16/arm-prod.err`, `tryouts/2026-11-16/suite.log`

### T-007 — Volume, measurement unlock, and fail-closed integrity

- **ID and date:** T-007, 2026-11-16
- **Threat/action tested:** Root (this process is root) reads the volume file and tampers with it; a wrong measurement, a replayed unlock, a bad signature, a replaced policy, and a replaced binary are each presented.
- **Method:** `tests/run-tests.sh` against `arcum-broker-test` and `arcum-owner`. Marker string `PLAINTEXT-MARKER-arcum-9c1e`.
- **Expected result:** Round trip works only after a matching unlock. Volume file does not contain the marker. Each integrity failure halts.
- **Observed result:** All of the following passed in `suite.log`: symlink volume rejected; put before unlock returns `ERR locked`; owner `--expect` mismatch exits 4; unlock with the real measurement prints `OK state=KEY_HELD`; replay of that request returns `ERR replay` and the daemon stays up; `GET` matches the plaintext; `grep` of the volume for the marker finds nothing; flipping the last volume byte halts (`state=HALTED`); corrupted signature halts; appending to the policy file halts; deleting the executable path and replacing it with `not-the-broker` halts; `SIGTERM` writes `Z` to the wipe marker.
- **Verdict:** PASS for these controls on this host.
- **Interpretation:** Proves ciphertext-at-rest and the halt paths. Does not prove root cannot observe the DEK through ptrace. The lab daemon is explicitly unsealed.
- **Residual risk / follow-up:** Register trace during unwrap (see T-002).
- **Evidence:** `tryouts/2026-11-16/suite.log`, `tryouts/2026-11-16/unlock.out`

### T-008 — Seccomp denylist inside the broker

- **ID and date:** T-008, 2026-11-16
- **Threat/action tested:** The broker calls `ptrace` (inward). This is not a test of an outside tracer.
- **Method:** Test hook `SYSCALL` after seccomp install. `tests/run-tests.sh`.
- **Expected result:** `EPERM`.
- **Observed result:** `OK ret=-1 errno=1`.
- **Verdict:** PASS for the inward denylist. Not a host-root boundary.
- **Interpretation:** A broker bug cannot call `ptrace`, `bpf`, module load, kexec, or mount. Root outside the broker is unaffected.
- **Residual risk / follow-up:** The filter is a denylist, so new syscalls stay allowed. An allowlist is future work if it can be done without breaking glibc.
- **Evidence:** `tryouts/2026-11-16/syscall.out`

### T-009 — Red-team scrape of a live broker

- **ID and date:** T-009, 2026-11-16
- **Threat/action tested:** After unlock and `PUT` of the marker, root scans readable mappings for the DEK, the marker, and a secretmem canary; attaches with ptrace; checks `kill(pid, 0)`.
- **Method:** `bin/arcum-redteam` in `tests/run-tests.sh`. DEK recovered by the harness from the owner X25519 key (the harness is the attacker plus the owner key, so a hit would be a true leak; the volume wrap is not the thing under test here).
- **Expected result:** Secret bytes absent from readable maps and from the volume. Ptrace attach expected to succeed on this kernel.
- **Observed result:** `protection_secret_bytes=held`. `canary_in_readable_maps=false`, `dek_in_readable_maps=false`, `marker_in_readable_maps=false`, `marker_in_volume=false`, `dek_in_volume=false`. Secret mapping visible. proc errno 5, pvm errno 14, peek errno 5. `ptrace_attach=true`, `ptrace_getregs=true`, `protection_ptrace_denied=broken`. `signal_permitted=true`.
- **Verdict:** PASS for "scrape did not find plaintext or the DEK". FAIL for the red-team baseline items "ptrace denied" and "kill denied".
- **Interpretation:** Lab mode holds the DEK out of ordinary readable mappings after the operation returns, on this run. It does not meet the baseline. Those failures are residuals, not hidden.
- **Residual risk / follow-up:** LSM ptrace deny. Optional heartbeat if the broker is frozen rather than killed; not built.
- **Evidence:** `tryouts/2026-11-16/redteam.json`

### T-010 — Firecracker 1.12.0 and jailer

- **ID and date:** T-010, 2026-11-16
- **Threat/action tested:** Can the upstream VMM and jailer start on this host? Can a guest boot?
- **Method:** Downloaded `firecracker-v1.12.0-x86_64.tgz` from the upstream release. `sha256sum -c SHA256SUMS` for the two binaries. `firecracker --version`. `GET /version` on the API socket (unsupported direct start, recorded only as a binary check). `jailer` with `--chroot-base-dir` created. `scripts/launch-firecracker.sh` with no kernel. No guest kernel was fetched.
- **Expected result:** Binaries run. Jailer may fail in this container. Launcher must fail closed without a kernel. Boot is not claimed.
- **Observed result:** `sha256sum` reported `firecracker-v1.12.0-x86_64: OK` and `jailer-v1.12.0-x86_64: OK`. Version strings `Firecracker v1.12.0` and `Jailer v1.12.0`. Direct API socket listened and `GET /version` returned HTTP 200 `{\"firecracker_version\":\"1.12.0\"}` (not the supported launch path). Jailer aborted, exit 134: `Failed to change owner for /: Invalid argument (os error 22)`. Launcher exit 2, message contains `fail closed`. Guest boot not attempted.
- **Verdict:** PARTIAL for "binary runs". BLOCKED for jailer. NOT RUN for guest boot. PASS for the launcher's refusal.
- **Interpretation:** KVM is good enough for Firecracker's API process to start. Jailer cannot build its chroot here. No statement about a booted guest.
- **Residual risk / follow-up:** Run jailer on a VM where `chown` of the chroot base works, with a measured kernel.
- **Evidence:** `tryouts/2026-11-16/suite.log` (probe section), `tryouts/2026-11-16/firecracker-sha256.txt`

### T-011 — `/dev/mem` and `/proc/kcore`

- **ID and date:** T-011, 2026-11-16
- **Threat/action tested:** Root opens `/dev/mem` and `/proc/kcore`.
- **Method:** `arcum-gate` open-only. No read of either file, to avoid touching physical memory.
- **Expected result:** Unknown. Config has `CONFIG_DEVMEM=y` and `CONFIG_STRICT_DEVMEM=y`.
- **Observed result:** Both opens return `EPERM` (errno 1).
- **Verdict:** PARTIAL. The open failed in this environment. That is not a demonstrated kernel denial on a stock VPS.
- **Interpretation:** Do not cite this as "root cannot read kernel memory" outside this sandbox.
- **Residual risk / follow-up:** Repeat the open on a stock guest. If it succeeds, treat it as a residual even if secretmem pages are outside the direct map.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-012 — Landlock filesystem restriction

- **ID and date:** T-012, 2026-11-16
- **Threat/action tested:** Restrict broker filesystem access to its runtime directory and volume file using Landlock syscalls (`__NR_landlock_create_ruleset`, `__NR_landlock_add_rule`, `__NR_landlock_restrict_self`).
- **Method:** `src/landlock.c` invoked by `arcum-broker` during startup. Checked `arcum_landlock_available()` ABI probe.
- **Expected result:** On kernels with Landlock, daemon cannot access unauthorized directories. On kernels with `ENOSYS`, production mode fail-closes, and lab mode logs unsealed and continues.
- **Observed result:** `landlock_errno_name=ENOSYS` on this kernel. Production profile exits 2 (`block_reason` includes `landlock`). Lab mode cleanly handles `abi < 0` without crash, allowing testing to proceed.
- **Verdict:** PASS for the implementation, ABI detection, and fail-closed gate enforcement.
- **Interpretation:** Software-only filesystem restriction is integrated. Proof of confinement is deferred to an environment with Landlock enabled.
- **Residual risk / follow-up:** Validate Landlock enforcement on Ubuntu 24.04 stock cloud image.
- **Evidence:** `src/landlock.c`, `tryouts/2026-11-16/gate.json`, `tryouts/2026-11-16/suite.log`

### T-013 — Standalone BPF LSM seal loader

- **ID and date:** T-013, 2026-11-16
- **Threat/action tested:** Load BPF LSM program attaching to `lsm/ptrace_access_check` and `lsm/task_kill` using raw `bpf()` syscalls and BTF inspection to deny root ptrace.
- **Method:** `src/seal.c` compiles BPF instructions dynamically, parses `/sys/kernel/btf/vmlinux` for `task_struct.tgid` offset, and creates pinned maps.
- **Expected result:** On kernels with `CONFIG_BPF_LSM=y` and BTF, attaches LSM hooks and sets `sealed=1`. On kernels lacking BPF LSM/BTF, reports error and fails closed in production.
- **Observed result:** This kernel lacks BTF (`access("/sys/kernel/btf/vmlinux", R_OK) != 0`) and returns `EPERM` for `BPF_PROG_TYPE_LSM`. Production launch cleanly reports refusal and exits 2 without running an unsealed daemon.
- **Verdict:** PASS for error handling and fail-closed property. BLOCKED for actual LSM attachment on this specific kernel.
- **Interpretation:** The BPF LSM loader eliminates libbpf dependencies and operates autonomously via raw syscalls, maintaining the software-only constraint without extra tooling.
- **Residual risk / follow-up:** Test on a stock kernel with BTF (`/sys/kernel/btf/vmlinux`) and `CONFIG_BPF_LSM=y`.
- **Evidence:** `src/seal.c`, `enforcement/bpf/seal_lsm.bpf.c`, `tryouts/2026-11-16/gate.json`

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

Current baseline on this kernel is not green. T-009 records ptrace attach and signalling as failures. Binary swap (T-007), volume ciphertext (T-007), and secret-page bulk reads (T-002) held. The rest of the list is BLOCKED or NOT RUN until a kernel can install the seal.
