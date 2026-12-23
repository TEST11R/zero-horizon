# Zero-Horizon Project Milestones

**Project:** Arcum Zero + embedded Mini Horizon V2
**Tracker revision:** ZH-MILESTONES-001
**Current checkpoint:** [checkpoints/LATEST.md](checkpoints/LATEST.md)
**Evidence ledger:** [checkpoints/TRYOUTS.md](checkpoints/TRYOUTS.md)
**Current remaining-work plan:** [docs/REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md)
**External dependency status:** [docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md](docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md)
**x86-64 guest qualification:** [docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md](docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md)
**CP147 task-kill/Guardian follow-up:** [docs/CP147-TASK-KILL-TASK-STORAGE-ENFORCEMENT.md](docs/CP147-TASK-KILL-TASK-STORAGE-ENFORCEMENT.md)
**CP148 untracked-target positive control:** [docs/CP148-UNTRACKED-TASK-SIGNAL-POSITIVE-CONTROL.md](docs/CP148-UNTRACKED-TASK-SIGNAL-POSITIVE-CONTROL.md)
**CP149 same-TGID sibling-thread control:** [docs/CP149-SAME-TGID-SIBLING-THREAD-SELF-SIGNAL.md](docs/CP149-SAME-TGID-SIBLING-THREAD-SELF-SIGNAL.md)
**CP150 recovery completion concurrency:** [docs/CP150-RECOVERY-CAPABILITY-COMPLETION-RACE.md](docs/CP150-RECOVERY-CAPABILITY-COMPLETION-RACE.md)
**CP151 prototype namespace/mount seccomp:** [docs/CP151-PROTOTYPE-NAMESPACE-MOUNT-SECCOMP.md](docs/CP151-PROTOTYPE-NAMESPACE-MOUNT-SECCOMP.md)
**CP152 prototype no-descendant seccomp:** [docs/CP152-PROTOTYPE-NO-DESCENDANTS-SECCOMP.md](docs/CP152-PROTOTYPE-NO-DESCENDANTS-SECCOMP.md)
**CP153 explicit bounded child environment:** [docs/CP153-EXPLICIT-BOUNDED-CHILD-ENVIRONMENT.md](docs/CP153-EXPLICIT-BOUNDED-CHILD-ENVIRONMENT.md)
**CP154 deterministic launch context:** [docs/CP154-DEFAULT-LAUNCH-CONTEXT.md](docs/CP154-DEFAULT-LAUNCH-CONTEXT.md)
**CP156 sealed executable snapshot:** [docs/CP156-SEALED-EXECUTABLE-SNAPSHOT.md](docs/CP156-SEALED-EXECUTABLE-SNAPSHOT.md)
**CP157 Landlock lifecycle policy:** [docs/CP157-LANDLOCK-LIFECYCLE-POLICY.md](docs/CP157-LANDLOCK-LIFECYCLE-POLICY.md)
**Detailed historical requirements:** [docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md)
**Historical milestone register:** [MILESTONES-DETAILS-ARCHIVE.md](MILESTONES-DETAILS-ARCHIVE.md)
**Last reviewed:** 2026-12-23 (CP157; 18 lifecycle scenarios, 10 repeats, ASan/UBSan compatibility build, clean GCC -fanalyzer, x86-64 cross-build and production-style AArch64 compile)

This tracker covers the unified `zero-horizon` workspace (ZH-000 through ZH-015). It governs integration work across Arcum Zero Core and Mini Horizon V2. It does not replace the component-level `components/mini-horizon/ROADMAP.md`.

## Latest scoped validation — CP142–CP157

- **CP142:** wrong caller subject/generation and capability-domain/subject/generation/expiry/proof-digest/MAC tampering rejected; failed checks leave authority unchanged.
- **CP143:** public recovery-journal completion refuses tampered capabilities and mismatched subject/generation without appending RECOVERED or advancing journal state.
- **CP144:** secret-memory capability binding rejects NULL, accepts same-mapping idempotency, rejects alternate mapping with EALREADY and leaves it untouched.
- **CP145:** exact broker fork inventory is enforced; daemon fork remains before secretmem setup and all post-secretmem child paths unmap inherited broker secret/identity pages.
- **CP146:** complete Zero Core x86-64 cross-build passed; 18 current-source QEMU TCG boots passed across six lanes: full seal initialization, Guardian owner-death, task-free cleanup, full-capacity cleanup, concurrent Guardian reaping and primary/standby failover.
- **CP147:** task-kill BPF follows direct protected-PID map misses into TASK_STORAGE, so enrolled forked workload descendants cannot bypass owner/Guardian signal checks. Guardian-backed ARM and inherited namespace seccomp regressions passed on x86 TCG 3/3 + 3/3.
- **CP148:** both protected supervisors can SIGCONT a live, genuinely untracked host task; the foreign target is not registered in the protected-PID map. CP147's protected forked-workload signal denial remains enforced.
- **CP149:** a held sibling pthread has its own TASK_STORAGE WORKLOAD record but shares its supervisor's TGID. The same-TGID self-signal branch allows SIGCONT via tgkill; the thread is then released and joined. No production BPF change.
- **CP150:** 16 processes sharing one genuine signed recovery capability race recovery completion. Three rounds each produce exactly one RECOVERED append and fifteen EINVAL losers; final journal is RECOVERED/generation 1/sequence 4 and later replay is refused. Test-only change.
- **CP151:** isolated userspace lifecycle launcher installs an architecture-checked seccomp baseline before CHILD_READY; eleven namespace/mount mutation syscalls return EACCES after exec. Fourteen lifecycle scenarios pass; ten repeat runs pass; ASan/UBSan, GCC analyzer and x86-64 cross-build pass. Prototype-only.
- **CP152:** isolated lifecycle seccomp additionally denies fork/vfork/clone/clone3 after exec, blocking standard descendant process/thread creation paths. Strict native suite 15/15 and ten repeat runs pass; GCC analyzer and x86-64 cross-build pass. ASan/UBSan passes the other 14 scenarios in a compatibility build without the no-descendant filter/test because the instrumented worker exits nonzero under that filter. Prototype-only.
- **CP153:** isolated lifecycle launcher requires explicit argv/envp, caps vector counts and bytes, validates unique KEY=VALUE entries and permits only PATH/LANG/LC_ALL/TZ/APP_*; parent environ is never inherited. Strict suite 16/16, ten repeats, GCC analyzer, x86-64 cross-build and production-style AArch64 compile pass. ASan/UBSan passes 15 applicable scenarios with the CP152 no-descendant compatibility exception. Prototype-only.
- **CP154:** child bootstrap sets cwd=/, umask=0077, RLIMIT_CORE=0, RLIMIT_NOFILE≤64 (or lower inherited hard limit) and RLIMIT_FSIZE≤64 MiB (or lower inherited hard limit), with descriptor cap applied after CLOEXEC setup. Strict suite 16/16, ten repeats, GCC analyzer, x86-64 cross-build and production-style AArch64 compile pass. ASan/UBSan passes 15 applicable scenarios with the CP152 compatibility exception. A disposable fs-verity enable probe returned EOPNOTSUPP on the tested /data ext4 mount; no executable immutability claim. Prototype-only.
- **CP156:** the isolated lifecycle launcher snapshots validated ELF sources into MFD_EXEC memfds, enforces a 128 MiB source limit, checks source metadata before/after copying, verifies WRITE/GROW/SHRINK/EXEC/SEAL seals and confirms pwrite denial. New regressions prove execution survives in-place source-inode mutation/path replacement and reject oversized ELF before fork. Strict suite 17/17, ten repeats, GCC analyzer, 16-scenario ASan/UBSan compatibility run, production-style AArch64 object compile and x86-64 cross-build pass. The x86 binary was not executed. Prototype-only; the sealed snapshot is not signed or cryptographically authorized.
- **CP157:** isolated lifecycle children install a fail-closed Landlock ABI-4+ policy before CHILD_READY: runtime directories read/execute-only, /etc read-only, /proc/self read/execute for the sealed-memfd compatibility path, /tmp limited to read/write/regular-file creation, and TCP bind/connect denied. The child closes inherited descriptors except its sealed image and status channel, preserving 32-member capacity under the RLIMIT_NOFILE cap. A regression confirms permitted runtime/marker I/O, denial of read/write to a DAC-readable /dev/shm file, and EACCES for TCP bind/connect. Strict suite 18/18, ten repeats, GCC analyzer and analyzer binary 18/18, ASan/UBSan 17 applicable scenarios, production-style AArch64 object compile and x86-64 cross-build pass; x86 binary not executed natively. Landlock ABI 8. Prototype-only: /tmp is not per-app private, /proc/self EXECUTE is a compatibility exception, UDP/other network paths and complete device/filesystem containment are not covered.
- **Verification:** CP150 AArch64 full build, portable suite, ASan+UBSan, source-custody checker and x86-64 recovery-test cross-compile passed. CP151 14-scenario lifecycle suite, ten repeats, ASan/UBSan, GCC analyzer and x86-64 cross-build passed. CP152 15-scenario strict lifecycle suite, ten repeats, GCC analyzer and x86-64 cross-build passed. CP153 16-scenario suite, ten repeats, GCC analyzer, x86-64 cross-build and production-style AArch64 object compile passed. CP154 16-scenario suite, ten repeats, GCC analyzer, x86-64 cross-build and production-style AArch64 object compile passed; ASan/UBSan scope is explicitly limited as noted above. CP156 17-scenario suite, ten repeats, GCC analyzer, 16 applicable ASan/UBSan scenarios, production-style AArch64 object compile and x86-64 cross-build passed. CP157 18-scenario suite, ten repeats, GCC analyzer, 17 applicable ASan/UBSan scenarios, production-style AArch64 object compile and x86-64 cross-build passed (Landlock ABI 8). The x86 binaries were not executed on native x86 hardware.
- **Adjacent suites:** full Mini Horizon V2 offline CI passed; Zero process-lifecycle prototype passed 18 strict scenarios. Its enroll/arm callbacks remain test stubs and are not production BPF/Zero wiring.
- **Dependency refresh:** SSDB GRID, Arcum Auth and Arcum Horizon source pins and qualification limits are recorded in the dependency audit linked above.

## Project status — NOT production-complete

ZH-013, ZH-015 and overall Zero Horizon remain PARTIAL. The remaining acceptance work is grouped in [REMAINING-WORK-PLAN.md](docs/REMAINING-WORK-PLAN.md). Detailed earlier engineering acceptance criteria are preserved in [REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md](docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md).

CP157 does not establish kernel-owned atomic child admission, complete process containment on every kernel, cryptographic source authorization or production measured-exec enforcement, full syscall allowlisting, complete per-tenant Landlock/cgroup/device isolation (including UDP and other network paths), native x86 hardware/KVM, Firecracker/jailer, TPM anti-rollback, physical power/controller-cache durability, provider snapshot rollback, independent kernel/LSM/BPF review, canonical installed SSDB/Auth services, AMF/ANP deployment, Zero-managed Mini Horizon production composition, live Arcum Horizon acceptance, Terminal V4 pilot or signed release/update/rollback/operations. QEMU TCG, process kill/reopen, seccomp prototype tests and portable tests are not substitutes for those gates.

## Earlier detailed notes

The previous full ZH-000–ZH-015 register is preserved in `MILESTONES-DETAILS-ARCHIVE.md`. The previous detailed remaining-work acceptance plan is preserved in `docs/REMAINING-WORK-PLAN-DETAILS-ARCHIVE.md`. Scoped CP081–CP157 evidence remains in `checkpoints/LATEST.md`, the history files and TRYOUTS ledger. See `checkpoints/history/ZH-CP-157-2026-12-23.md` for the latest incremental milestone.
