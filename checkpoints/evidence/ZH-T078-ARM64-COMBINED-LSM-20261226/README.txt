ZH-T078 AArch64 combined Zeromium + BPF LSM CP167/Guardian qualification
Date: 2026-12-26 IST
Kernel source: /data/zeromium-build/21c-b5-grok/kernel
Kernel source commit: 4c7fe8a6e42d1f4d25ef3f551c3cbc76c70131fb (clean tree)
AArch64 Image SHA-256: 61aaa2d5e031d656e287a4c2b0e9357566a487ac5901badfb9aeeb961f840588
AArch64 vmlinux SHA-256: e4f5969007bc5000c6fae3bd5b38c6e6539393ffbbf1e43bc46b8473ee638258
AArch64 config SHA-256: 029aa226801df0aa59efe05f0790fdc82901326e717e505353d34e2d4f435d4f
Effective config includes CONFIG_BPF_LSM=y, CONFIG_DEBUG_INFO_BTF=y, CONFIG_FUNCTION_TRACER=y, CONFIG_DYNAMIC_FTRACE=y and CONFIG_DYNAMIC_FTRACE_WITH_ARGS=y. ARM64 does not expose the x86 DYNAMIC_FTRACE_WITH_REGS option in this config. BTF task_struct data was parsed with pahole.

QEMU: virt machine, Cortex-A72, TCG, 2 vCPUs, 1 GiB RAM.
LSM command line: capability,bpf,zeromium.
Rootfs template: 21c-qemu-control-r2/rootfs-r3 (static ARM64 BusyBox). The template does not contain a readable zcored measurement.

Combined LSM matrix: 21/21 fresh QEMU runs passed, 3 runs each for:
- full-seal-init
- guardian-owner-death
- task-free-cleanup
- task-free-capacity-cleanup
- task-free-concurrent-reaper
- task-free-capacity-primary-crash-after-signal
- supervisor-exit-cleanup

All 21 logs show BPF hooks loaded and pinned (18 links). Full-seal-init passed the procfs policy E2E 3/3: owner can read /proc/cmdline and /proc/self/status; non-owner receives EPERM for /proc/self/status but can still read /proc/cmdline. CP102 primary/standby failover assertions passed 3/3.

The AArch64 guest binary used in this matrix had SHA-256 e19ff6766780a726da45641080761d684f7ebf80a5b044fe161f1b42caee2b66 (recorded in runner-input-sha256.txt). The source-runner-executed.sh file is the runner used for this matrix; source-runner-current.sh includes the subsequent cleanup of brittle CP102 console-line matching in favor of the guest's stable PASS markers.

Important limit: kernel logs report zcored_sha256=absent_unreadable and policy binding disabled; no protected identity is granted. This validates the combined LSM/CP167 BPF path under QEMU, not a measured production boot or authenticated D4 image. DEBUG_FS/KPROBE_EVENTS/UPROBE_EVENTS and tracefs/debugfs mediation remain security review gates. No production image, key, service, firewall or public port was changed.
