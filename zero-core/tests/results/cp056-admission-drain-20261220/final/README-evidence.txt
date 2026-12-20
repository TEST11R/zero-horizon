CP-056 atomic task-admission/drain evidence
Date: 2026-12-20
Repository checkout: /data/gpt-zero/zero-horizon-cp050
Branch: work/zh050-lock-witness-authority
Base commit: f224f126fa2ab025ae9f65c9fad0a8a0fa435063
Kernel: Oracle 7.0.0-1017-oracle (AArch64 Image, booted with QEMU TCG)

Matrix:
- Full production seal initialization: 3/3.
- Two-supervisor arm and concurrent 64-token fork/vfork/clone3/pidfd-clone/pthread admission test: 3/3.
- Lease expiry, close gate, drain, two-pass group teardown and owner subreaper wait/reap: 3/3.
- The lease-expiry logs are from the runner revision that requires ZH056_ADMISSION_DRAIN_PASS. Each records task-admission-drain closed=1 in_flight=0 between iterator pass 0 (revoke) and pass 1 (SIGKILL).

Files:
- bpf-full-seal-init-run-N.serial.log.gz: production attach/verifier/arm initialization.
- bpf-arm-success-run-N.serial.log.gz: existing concurrent two-supervisor admission regression.
- bpf-lease-expiry-run-N.serial.log.gz: explicit CP-056 drain marker and teardown evidence.
- *input-sha256.txt: kernel, guest binary, initramfs and serial-input hashes as emitted by the runner.
- SHA256SUMS: hashes of every retained compressed serial log and input-hash inventory.

Qualification limit:
The lease-expiry guest reaches the drain with zero pending admissions. A deterministic kernel-level test that blocks a real task_alloc after reservation and releases it only after the reaper has closed admission remains open. The separate portable task-admission-cas-test exercises held reservations and close races but is not kernel interleaving evidence. QEMU TCG is not native-hardware or production-KVM evidence.