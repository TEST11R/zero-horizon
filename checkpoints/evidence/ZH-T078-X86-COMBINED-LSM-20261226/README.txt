ZH-T078 x86_64 combined LSM qualification evidence
Date: 2026-12-26 IST
Kernel source: /data/zeromium-build/21c-b5-grok/kernel
Kernel source commit: 4c7fe8a6e42d1f4d25ef3f551c3cbc76c70131fb (clean tree)
Kernel bzImage SHA-256: 35abf642809462d6834ac690e726710e21eca644b29127bf812b5834b298d47a
Kernel vmlinux SHA-256: 637097cea884ed1373780fa320970b7e106af6d23ecac635216172a45128d8b5
Kernel config SHA-256: 4693816f9ffef95c0d89c322080a1517adf167b2508e452c6262403899fc37b8
Effective config includes BPF_LSM, DEBUG_INFO_BTF, FUNCTION_TRACER, DYNAMIC_FTRACE, DYNAMIC_FTRACE_WITH_REGS and network support.

Combined LSM matrix: 21/21 fresh QEMU TCG runs passed, 3 runs each for:
- full-seal-init
- guardian-owner-death
- task-free-cleanup
- task-free-capacity-cleanup
- task-free-concurrent-reaper
- task-free-capacity-primary-crash-after-signal
- supervisor-exit-cleanup

Runner's default lsm list is lockdown,capability,landlock,yama,apparmor,bpf,ima,evm,zeromium. Guest active LSM order logs show capability,bpf,zeromium. CP102's guest test itself validates exact INFLIGHT -> ACCEPTED progress, primary death, standby takeover and full inventory retirement. The runner intentionally checks stable PASS markers rather than console counter strings that can be interleaved by printk.

Separate proc-policy E2E: combined LSM full-seal-init passed with an added test. Seal owner can read /proc/cmdline and /proc/self/status; a non-owner receives EPERM for /proc/self/status and can still read /proc/cmdline using the exact procfs inode identity captured during seal init.

Implementation changes in zero-core/src/seal.c:
- Removed all BPF_FUNC_probe_read_kernel calls from the Zero Core BPF programs to comply with Zeromium LOCKDOWN_BPF_READ_KERNEL.
- Direct BTF-typed task_struct reads in task iterator, task-exit and task_free LSM programs.
- Successful fork publication now uses a BTF-typed wake_up_new_task fentry link, before child enqueue/run.
- Proc cmdline exception compares 64-bit inode identity; other procfs files remain owner-only; bpffs remains owner-only.

Important limit: the disposable initramfs does not contain a readable zcored measurement. Kernel logs report zcored_sha256=absent_unreadable and policy binding disabled; no protected identity is granted. This proves combined LSM and CP167 BPF program integration, not a production measured boot or D4 image. DEBUG_FS, KPROBE_EVENTS and UPROBE_EVENTS remain enabled in this lab config; tracefs/debugfs and per-target tracing/probe mediation remain security review gates. No production image, key, service, firewall or public port was changed.
