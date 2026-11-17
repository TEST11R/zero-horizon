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

## Checkpoint — 2026-11-17, seventh implementation revision

- **Stage:** in progress. A Debian 12 cloud kernel in a KVM guest loaded the BPF LSM seal and root `PTRACE_ATTACH` of a protected pid returned `EPERM` (T-023). This host kernel still cannot attach it. Confidentiality of a live broker on this host is unchanged: XMM during `GET`, and an injected `write` of the whole DEK.
- **Completed:**
  - Platform gate, measurement unlock, red-team scrape, inward seccomp, production fail-closed arm, Firecracker launcher refusal (T-001–T-011).
  - `src/seal.c`, `src/landlock.c`, `src/apparmor.c`, wired into production arming as Seal, then AppArmor, then Landlock, then seccomp (T-012, T-013). Attachment on this host stays BLOCKED (`CONFIG_SECURITY` is off, Landlock is `ENOSYS`, BPF LSM returns `EPERM`, no BTF).
  - Seal loader fixes (T-022, T-023). The BTF walker, jump targets, and `BPF_LINK_CREATE` layout are checked. Two further bugs showed up only under a real LSM verifier: `BPF_LSM_MAC` was hardcoded as 10, and the program treated `r1` as `task_struct *` instead of the LSM context pointer. Both are fixed. The guest boot is the attachment test.
  - In-tree AES-256-GCM checked against OpenSSL. AES-NI expand and encrypt are noinline asm with no stack frame (T-020).
  - The broker closes the secretmem fd after `mmap` (T-014). Seccomp denies `prctl` from inside the broker (T-019) and from a redirected `syscall` instruction, and it does not stop `write` of the secret page (T-021).
  - Optional `--supervise` watcher. It loses if stopped first (T-018). Not a seal.
- **Outstanding:**
  - This host (kernel `6.12.8+`, `CONFIG_SECURITY` off) still lets root ptrace the broker. T-023 did not run here.
  - T-023's target was a `pause` loop, not a broker in `KEY_HELD`. T-020 and T-021 were not re-run inside the guest. The XMM window and the injected `write` are still open on any kernel where attach succeeds only in theory.
  - Production `arm` was not run in the guest and must stay fail-closed there: that cloud config has no `CONFIG_MEMFD_SECRET`, and the guest had no Firecracker or jailer. A seal of ptrace is not a production arm.
  - Guest RAM is ordinary host memory. Same-kernel root on this host can still read it. The guest does not seal this host.
  - Stock Ubuntu 22.04, Ubuntu 24.04, and Debian 12 as the machine's own kernel, not as a nested probe.
- **Decisions and rationale:**
  - Production arming stays fail-closed when the seal cannot be installed. Lab remains `lab-only-not-a-sealed-environment`. Do not weaken the gate to match the guest.
  - T-022 was a bytecode and parser test. T-023 is the first observed ptrace deny, and only inside the guest described there.
  - A seccomp check on `instruction_pointer` would not stop T-021. The injected call uses a real `syscall` insn. `write` and `openat` stay allowed because the broker needs them.
  - AES-NI removed the stack spill. It did not remove the round key from XMM.
  - The watcher is not a substitute for an LSM. Hardware confidential computing stays out of scope.
  - `kill(2)` of `SIGKILL` was denied by the guest hook and the target stayed running. That does not cover kernel `force_sig` paths, which were not tested.
- **Risks and residuals:** On this host, root who single-steps `GET` observes a 16-byte half of the DEK in XMM (T-020), and root who redirects one `syscall` instruction copies all 32 bytes out through `write` (T-021). The guest seal does not close those until the broker itself runs under that hook. Stopping the watcher restores ptrace. `/dev/mem` and `/proc/kcore` remain an environment `EPERM` on this host. Nested guest RAM is visible to host root.
- **Next checkpoint:** Boot stock Debian 12 or Ubuntu 24.04 as the host kernel, not as a throwaway initrd. If that kernel has `memfd_secret`, BPF LSM, AppArmor, Landlock, BTF, Firecracker, and jailer, production `arm` must exit 0 and a sealed broker must deny `PTRACE_ATTACH` so T-021's injected `write` does not run. Re-run T-020 there. `stack` or `heap` during `GET` is still a failure. The Debian 6.1 cloud image used in T-023 has no `CONFIG_MEMFD_SECRET`, so it cannot be that production host by itself. `xmm`, and an injected `write` that matches the DEK, remain failures of the seal wherever attach is still possible.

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
- **Verdict:** PASS for the implementation, ABI detection, and fail-closed gate enforcement. BLOCKED for an actual confinement test. The syscall is `ENOSYS`, so no ruleset was installed.
- **Interpretation:** The loader is integrated. It is not evidence that a directory was denied.
- **Residual risk / follow-up:** Validate Landlock enforcement on a kernel where syscall 444 exists.
- **Evidence:** `src/landlock.c`, `tryouts/2026-11-16/gate.json`, `tryouts/2026-11-16/suite.log`

### T-013 — Standalone BPF LSM seal loader

- **ID and date:** T-013, 2026-11-16
- **Threat/action tested:** Load BPF LSM program attaching to `lsm/ptrace_access_check` and `lsm/task_kill` using raw `bpf()` syscalls and BTF inspection to deny root ptrace.
- **Method:** `src/seal.c` builds BPF instructions, parses `/sys/kernel/btf/vmlinux` for `task_struct.tgid`, and creates pinned maps. Production arming calls it and exits if it fails.
- **Expected result:** On kernels with `CONFIG_BPF_LSM=y` and BTF, the program attaches. On this kernel, production refuses and lab does not claim a seal.
- **Observed result:** No `/sys/kernel/btf/vmlinux`. `BPF_PROG_TYPE_LSM` returns `EPERM`. `CONFIG_SECURITY` is not set. Production `arm` exits 2. The program was not attached.
- **Verdict:** PASS for fail-closed refusal. BLOCKED for attachment. Not a ptrace denial.
- **Interpretation:** The loader is in the tree and does not need libbpf to compile. It did not install a hook here.
- **Residual risk / follow-up:** Re-run on a kernel with BTF and `CONFIG_BPF_LSM=y`, then repeat T-009's attach from root.
- **Evidence:** `src/seal.c`, `tryouts/2026-11-16/gate.json`, `tryouts/2026-11-16/arm-prod.err`

### T-014 — `pidfd_getfd` and `map_files` on a secret page

- **ID and date:** T-014, 2026-11-16
- **Threat/action tested:** Root takes the `memfd_secret` file descriptor with `pidfd_getfd`, reopens `/proc/pid/fd/N`, and opens `/proc/pid/map_files/<range>`.
- **Method:** `bin/arcum-paths`. Canary `ARCM-CANARY-SECRET-7f3a9c`. Two phases: fd still open, then the child closes it.
- **Expected result:** Unknown. `memfd_secret` is documented as visible only to the owning process. A stolen fd might still map.
- **Observed result:** Fd open: `pidfd_getfd` errno 0, `mmap` errno 0, `mmap_canary=true`. `pread` errno 29 (`ESPIPE`), canary not returned that way. `/proc/pid/fd` reopen errno 6 (`ENXIO`). `map_files` errno 1 (`EPERM`). Fd closed: fd path gone, `pidfd_getfd` errno 9 (`EBADF`), `mmap_canary=false`, `map_files` still `EPERM`.
- **Verdict:** FAIL for an open secret fd (root read the canary). PASS for the broker's close-after-mmap posture, confirmed on the live broker (`secret_fd_present=false`, `pidfd_errno=9`).
- **Interpretation:** The secret mapping is not enough if the fd remains in the table. `pidfd_getfd` duplicates it and `mmap` honors it. Closing the fd removes that path on this kernel. `map_files` was not a read path here.
- **Residual risk / follow-up:** A broker that reopens or leaks the fd regresses this. The suite asserts `mmap_canary=false` after close.
- **Evidence:** `tryouts/2026-11-16/paths.json`, `tryouts/2026-11-16/redteam.json`

### T-015 — Writes into secretmem, and core dumps

- **ID and date:** T-015, 2026-11-16
- **Threat/action tested:** Root writes the secret page with `process_vm_writev`, `/proc/pid/mem` `pwrite`, and `PTRACE_POKEDATA`. Separately, a child aborts with the canary in secretmem.
- **Method:** `bin/arcum-paths`. Core pattern on this host is the literal `core` (not a systemd pipe). Anonymous canary `ARCM-CANARY-ANON-bbbbbbbb` is the control that the core file was actually readable.
- **Expected result:** Writes might fail the same way reads do. A core might include secret pages.
- **Observed result:** `pvm_write_errno=14` (`EFAULT`), `proc_mem_pwrite_errno=5` (`EIO`), `poke_errno=5` (`EIO`). The child reported the first secret byte unchanged. Dumpable 1: core produced, secret canary present, anon canary present. Dumpable 1 with `MADV_DONTDUMP`: core produced, secret canary still present. Dumpable 0: no core file.
- **Verdict:** PASS for those three writes. FAIL for `MADV_DONTDUMP` as a substitute for non-dumpable. PASS for `PR_SET_DUMPABLE=0` on this host (no core file).
- **Interpretation:** Secret pages are not writable by those three calls here. They are included in a core if the process is dumpable, and `MADV_DONTDUMP` did not stop that. The broker sets dumpable to 0 and denies `prctl`.
- **Residual risk / follow-up:** T-019 tests the filter from inside the broker. A tracer redirecting `rip` onto a `syscall` instruction was not executed as its own case; seccomp still applies to that syscall.
- **Evidence:** `tryouts/2026-11-16/paths.json`

### T-016 — Yama `ptrace_scope` on this kernel

- **ID and date:** T-016, 2026-11-16
- **Threat/action tested:** Can `kernel.yama.ptrace_scope=3` deny `PTRACE_ATTACH` from root, and can root lower it afterwards?
- **Method:** `arcum-paths` checks `/proc/sys/kernel/yama/ptrace_scope`. `zcat /proc/config.gz` looks for `CONFIG_SECURITY`.
- **Expected result:** The config string contains `yama`. The sysctl might still be absent if the LSM framework is off.
- **Observed result:** `yama_sysctl=false`. `config_security_off=true`. `CONFIG_LSM="yama,loadpin,safesetid,integrity"` is present and `CONFIG_SECURITY` is not set. No scope was written. Attach in the same run succeeded.
- **Verdict:** BLOCKED. The control is not in this kernel. Not a failed write.
- **Interpretation:** There is no software ptrace-scope to arm. Production refusal stays correct.
- **Residual risk / follow-up:** Do not cite the `CONFIG_LSM` string as a live Yama.
- **Evidence:** `tryouts/2026-11-16/paths.json`

### T-017 — Single-step the broker during `GET`

- **ID and date:** T-017, 2026-11-16
- **Threat/action tested:** While the lab broker decrypts an object, root single-steps and looks for the DEK in general-purpose registers (two aligned 8-byte slices, or one non-zero slice), XMM registers (16-byte half), the stack, and other readable mappings.
- **Method:** `bin/arcum-redteam --trace-steps 1500000 --trace-name obj` after unlock and `PUT` of `PLAINTEXT-MARKER-arcum-9c1e`. The helper issues `GET` only after attach. Cap was not hit.
- **Expected result:** Unknown. The key schedule is in secretmem. Compiler spills or a stack copy would still show the raw key.
- **Observed result:** `trace_dek_site=stack`, `trace_dek_step=251960`, `trace_steps=720130`. The post-`GET` scrape in the same run reported `protection_secret_bytes=held` and `dek_in_readable_maps=false`. The broker stayed up.
- **Verdict:** FAIL for "the DEK is not in ordinary memory during AEAD". PASS for the scanner, and PASS for "not found after the call returned" on this run.
- **Interpretation:** Moving the schedule into `memfd_secret` removed the long-lived EVP heap copy and did not stop a 16-byte half of the DEK from appearing on the stack during the operation. A tracer who single-steps `GET` can take it. Sampling is bounded; absence on other sites is not a proof those sites never hold a shorter fragment.
- **Residual risk / follow-up:** Re-run with a round function that does not keep block state on the stack. Done in T-020. Do not treat `none` from a capped run as success; an earlier attempt at 250000 steps never reached the end of `GET`.
- **Evidence:** `tryouts/2026-11-16/trace-t017.json`, `tryouts/2026-11-16/suite-r2.log`

### T-018 — Watcher versus a tracer

- **ID and date:** T-018, 2026-11-16
- **Threat/action tested:** A second process polls `TracerPid` and `SIGKILL`s the broker. Case A leaves the watcher running. Case B `SIGSTOP`s the watcher first.
- **Method:** `arcum-broker daemon --supervise`, then `arcum-redteam --hold-trace-ms`. Alive means `/proc/pid/status` state is not `Z` or gone. `kill(pid, 0)` on a zombie was tried first and falsely reported alive; that check was replaced before this evidence.
- **Expected result:** Case A dies. Case B stays attachable. Neither is a seal.
- **Observed result:** Case A: `ptrace_attach=true`, `alive_after_hold=false`. Case B: `ptrace_attach=true`, `alive_after_hold=true`.
- **Verdict:** PARTIAL as a mitigation. PASS for both observations. Not a production control.
- **Interpretation:** The watcher beats a tracer who does not touch it. Root stops the watcher, then traces. Production arming does not enable this and still refuses.
- **Residual risk / follow-up:** None that would turn this into a seal without an LSM.
- **Evidence:** `tryouts/2026-11-16/hold-naive.json`, `tryouts/2026-11-16/hold-hostile.json`

### T-019 — Seccomp denies `prctl` inside the broker

- **ID and date:** T-019, 2026-11-16
- **Threat/action tested:** After the filter is installed, the broker calls `prctl(PR_GET_DUMPABLE)`.
- **Method:** `arcum-broker-test client prctl` in `tests/run-tests.sh`.
- **Expected result:** `EPERM`, because T-015 showed a dumpable process cores secretmem.
- **Observed result:** `OK ret=-1 errno=1`. Suite line `PASS broker seccomp denies prctl`.
- **Verdict:** PASS for the inward filter. Redirected RIP is T-021, not this entry.
- **Interpretation:** The broker cannot turn dumpable back on through `prctl`. Combined with T-015, a normal abort does not write a core. A tracer who only attaches still has `GETREGS`, and T-020 shows a DEK half in XMM during `GET`.
- **Residual risk / follow-up:** Redirected `prctl` and redirected `write` are measured in T-021.
- **Evidence:** `tryouts/2026-11-16/suite-r2.log`

### T-020 — AES-NI round function, single-step `GET` again

- **ID and date:** T-020, 2026-11-16
- **Threat/action tested:** Same as T-017, after the block function stopped keeping AES state in a C stack array. Root single-steps `GET` and looks for a 16-byte DEK half in GPR, XMM, the stack window, and other readable mappings.
- **Method:** `src/aead.c` AES-NI `aesni_expand` / `aesni_encrypt` (noinline asm, schedule in `memfd_secret`, XMM cleared before `ret`). `bin/arcum-owner selftest` compared the result to OpenSSL. `bin/arcum-redteam --trace-steps 1500000 --trace-name obj`. XMM, GPR, and a 512-byte window around `rsp` are sampled every instruction. The full `[stack]` mapping is sampled every 80 steps. Other readable maps every 400. The suite fails if the site is `stack`, `stack8`, `heap`, or `heap8`.
- **Expected result:** The stack site from T-017 goes away. A half of the raw key still appears in XMM, because AddRoundKey of a zero block (GHASH `H`) is that half, and AES-NI holds the round key in XMM.
- **Observed result:** `trace_dek_site=xmm`, `trace_dek_step=293813`, `trace_steps=675620`. Cap was not hit. The broker stayed up. The same run's post-`GET` scrape reported `protection_secret_bytes=held`. `objdump` of `aesni_expand` and `aesni_encrypt` shows no stack frame: the functions start at `movdqu` and return after `pxor` of xmm0–xmm4. `arcum-owner selftest` printed `OK selftest`.
- **Verdict:** PASS for "the 16-byte half is not in ordinary memory on this run." FAIL for "a single-stepper cannot read the DEK." `xmm` is the residual, not a seal.
- **Interpretation:** Removing the stack state fixed the T-017 spill. It did not remove the round key from the architectural registers the instruction uses. A tracer who single-steps `GET` still takes the half. Absence from the stack is for this sampling pattern: every instruction in the `rsp` window and XMM, and every 80 steps for the rest of `[stack]`. It is not a proof about a different compiler or a CPU without AES-NI (that path still exists and was not the one this broker executed).
- **Residual risk / follow-up:** Only a ptrace deny (the seal, still BLOCKED) closes this. Do not treat another round-function tweak as a substitute.
- **Evidence:** `tryouts/2026-11-16/trace.json`, `tryouts/2026-11-16/suite-r3.log`

### T-021 — Tracer redirects RIP onto a `syscall` instruction

- **ID and date:** T-021, 2026-11-16
- **Threat/action tested:** Root attaches to the lab broker after unlock, points RIP at a real `syscall` insn in an executable mapping, and runs two calls. First `prctl(PR_GET_DUMPABLE)`, which seccomp denies. Then `openat` of a fresh path plus `write` of 32 bytes from the `secretmem` mapping. The file is compared to the DEK unwrapped with the owner key, then unlinked. Registers are restored and the broker is detached.
- **Method:** `bin/arcum-redteam --inject` in `tests/run-tests.sh`, after the T-020 trace, while the daemon is in `KEY_HELD`. A standalone probe of the same sequence against a paused child was run first (`prctl` rax `-1`, `write` rax `32`, file matched); the suite measurement is the broker.
- **Expected result:** `prctl` still returns `-EPERM` (`-1`). `write` is not on the denylist, the process can read its own secret page, and the file matches the DEK. The broker keeps running if registers are restored.
- **Observed result:** `prctl_ret=-1`, `openat_ret=7`, `write_ret=32`, `exfil_match=true`, `regs_restored=true`, `alive_after=true`. The next `status` was still `state=KEY_HELD`. Later tamper, bad signature, policy swap, and binary swap still halted that same daemon. The exfil file was unlinked inside the harness after the compare; it is not in the evidence directory.
- **Verdict:** FAIL for "secretmem stops a tracer." PASS for the denylist still applying to a redirected `prctl`. PASS for the observation that `write` copies the key. Not a seal.
- **Interpretation:** Outside reads of secretmem fail (T-002). They are irrelevant once the tracer runs the broker's own `write`. Filtering on `instruction_pointer` does not separate this from glibc, because both execute the same `syscall` opcode. Closing it requires `PTRACE_ATTACH` to fail.
- **Residual risk / follow-up:** Re-run on a kernel where the seal attaches. Expect `ptrace_attach=false` and no file. Do not add `write` to the denylist; the broker needs it.
- **Evidence:** `tryouts/2026-11-16/inject.json`, `tryouts/2026-11-16/suite-r4.log`

### T-022 — Seal bytecode and BTF walker, without attachment

- **ID and date:** T-022, 2026-11-16
- **Threat/action tested:** If this host ever had BTF and `CONFIG_BPF_LSM`, would `src/seal.c` resolve the hook and return allow/deny from the sealed flag? This is not a test that the program loaded as an LSM.
- **Method:** `arcum_seal_selfcheck`, called from `arcum-owner selftest`. Three checks. (1) Every conditional jump in the ptrace and task_kill programs must land on `mov r0, 0`, not on the deny `exit`. The previous offsets were +11 and +9, which land on that `exit`. (2) A synthetic BTF blob with an `ARRAY` and a 2-parameter `FUNC_PROTO` before `task_struct` and the two hook funcs. The old walker did not skip those trailers. A kflag struct member stores bit offset 64 with the high byte set; the parser must mask it. (3) The same sealed-flag decision as a `BPF_PROG_TYPE_SOCKET_FILTER`, accepted by the verifier and executed with `BPF_PROG_TEST_RUN`. Map value 0, 1, and 2. A 2-instruction LSM load is attempted and not attached.
- **Expected result:** Jumps and the synthetic BTF parse succeed. Test-run returns 3, then 7, then 3. Value 2 returning 2 would be the old jump bug (the hook returned the raw map word). LSM load fails.
- **Observed result:** `seal-selfcheck jumps=ok btf=ok tgid_off=4 ptrace_id=6 kill_id=7 kflag_off=8 socket=ok run=3/7/3 run_errno=0 lsm_errno=1`. `lsm_errno=1` is `EPERM`. Verifier log for that load was empty.
- **Verdict:** PASS for the parser, the jump targets, and the socket-filter execution. BLOCKED for an LSM seal. Not loaded, not attached, not a ptrace deny.
- **Interpretation:** The socket program does not read `task_struct`. A kernel with BTF may still reject the real hook for a bad offset or a missing `bpf_lsm_*` function. `BPF_LINK_CREATE` no longer has the extra pad word; that path was not executed here because the program never loaded. Production arming still refuses before any of this runs.
- **Residual risk / follow-up:** On a kernel with BTF and `CONFIG_BPF_LSM=y`, load the real hook and record the verifier log, then try `PTRACE_ATTACH`. Do not treat T-022 as that result.
- **Evidence:** `tryouts/2026-11-16/suite-r5.log` (selftest line). The same line was printed by `bin/arcum-owner selftest` before the suite. Re-run after the T-023 loader fixes, on this same host, printed that same line (`lsm_errno=1`). The full suite was not re-run.

### T-023 — BPF LSM seal on a Debian 6.1 cloud guest

- **ID and date:** T-023, 2026-11-17
- **Threat/action tested:** On a kernel that actually has BPF LSM and BTF, does root `PTRACE_ATTACH` of a protected pid fail, and does an unprotected pid stay attachable? Also, does `kill(2)` of `SIGTERM` and `SIGKILL` fail? This is not a production arm and not a test of this host.
- **Method:** Static `bin/arcum-seal-try` (`src/seal_try.c` + `src/seal.c`) packed as a gzip newc initrd, pid 1, under QEMU 7.2 with `-machine pc,accel=kvm:tcg -cpu max -m 768 -nic none`. Kernel image `linux-image-6.1.0-50-cloud-amd64` `6.1.176-1` (`vmlinuz-6.1.0-50-cloud-amd64`), cmdline `rdinit=/init console=ttyS0`. That package's config has `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_SECURITY=y`, `CONFIG_SECURITY_YAMA=y`, `CONFIG_SECURITY_APPARMOR=y`, `CONFIG_LSM` ending in `bpf`, and no `CONFIG_MEMFD_SECRET` line. The probe mounts devtmpfs, procfs, sysfs, and securityfs, attaches to a `pause` child, calls `arcum_seal_init` / `arcum_seal_add_pid` / `arcum_seal_arm`, attaches again, attaches to a second unprotected child, then sends signal 0, `SIGTERM`, and `SIGKILL`. Liveness is `waitpid(WNOHANG)==0`, not `kill(pid,0)`, because signal 0 is itself the `task_kill` hook. Two earlier boots of the unfixed loader are part of the result: `expected_attach_type` 10 (`BPF_CGROUP_INET4_CONNECT`, not `BPF_LSM_MAC` 27) was rejected with `EINVAL` and `processed 0 insns`; after that constant was corrected, a direct load of `task_struct.tgid` from `r1` was rejected with `EPERM` and `invalid bpf_context access off=2420 size=4`. The program now loads argument 0 as a `u64` from the LSM context and reads `tgid` from that pointer. Those two failed serial logs were overwritten by the successful boot; the strings above were copied off the console at the time.
- **Expected result:** Before the seal, attach returns 0. After arm, attach of the protected pid returns `EPERM` (1). Attach of the other pid returns 0, so this is not Yama scope 3 and not a global ptrace break. `SIGTERM` returns `EPERM` and the child is still running. `SIGKILL` may or may not be enforceable; record it. A verifier rejection is a failed load, not a crash.
- **Observed result:** `arcum-seal: task_struct.tgid offset = 2420 bytes`, `btf ptrace=78606 kill=78481 attach_type=27`, `BPF LSM hooks loaded`. `RESULT {"lsm":"lockdown,capability,landlock,yama,apparmor,tomoyo,bpf","yama":"0","btf":true,"attach_before":0,"seal_init":0,"seal_errno":0,"add_pid":0,"arm":0,"attach_after":1,"attach_other":0,"sigterm":1,"sig0":1,"sleeper_alive_after_sigterm":true,"sigkill":1,"sleeper_alive_after_sigkill":true}`. Yama's scope was 0. Errno 1 is `EPERM`. The sleeper was still running after `SIGKILL`. QEMU then powered off (`reboot: Power down`, exit 0).
- **Verdict:** PASS for "root `PTRACE_ATTACH` of a sealed pid returns `EPERM` on this guest kernel, and an unsealed pid stays attachable." PASS for "`kill(2)` of signal 0, `SIGTERM`, and `SIGKILL` returns `EPERM` and the target keeps running," on this one boot. Not a production seal. Not a result about this host. Not a DEK measurement.
- **Interpretation:** The hook that loaded is `bpf_lsm_ptrace_access_check` / `bpf_lsm_task_kill`, armed through the sealed-flag map. Scope 0 plus a successful attach of the other pid is what makes the `EPERM` attributable to the program rather than Yama. `landlock` and `apparmor` appear in the LSM list; neither syscall nor profile was exercised. The guest has no secretmem, so the broker's DEK placement was not tested, and T-021 was not repeated. Host root on the machine that ran QEMU can read guest RAM; nesting is not a hiding place. Production arming on the outer host still refuses (`bpf-lsm` among others). `bin/arcum-owner selftest` on the outer host after the loader edits still printed the T-022 line with `lsm_errno=1`.
- **Residual risk / follow-up:** Run the broker, not a `pause` child, on a host kernel that has both this LSM and `memfd_secret`. Then repeat T-020 and T-021. Kernel `force_sig` (OOM, or a fatal signal generated inside the kernel) was not sent. bpffs pin replacement and `bpftool` detach were not attempted. Do not treat T-023 as `arm --profile production`.
- **Evidence:** `tryouts/2026-11-17/guest-seal.log`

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

Current baseline on this kernel is not green. T-009 records ptrace attach and signalling as failures. T-020 records a DEK half in XMM during `GET` (the T-017 stack copy was not reproduced after AES-NI). T-021 records that a redirected `write` copies the 32-byte DEK out of `secretmem`; redirected `prctl` still returns `-EPERM`. T-018 records that stopping the watcher restores ptrace. T-022 records that the seal bytecode's jumps and BTF walker were wrong and are now checked in a socket filter; the LSM program still does not load here. T-023 records a ptrace and `kill(2)` deny, including `SIGKILL`, but only inside a Debian 6.1 cloud guest, against a `pause` child, with no DEK. Binary swap (T-007), volume ciphertext (T-007), secret-page bulk reads (T-002), and the closed secret fd (T-014) held. The rest of the list is BLOCKED or NOT RUN on this kernel.
