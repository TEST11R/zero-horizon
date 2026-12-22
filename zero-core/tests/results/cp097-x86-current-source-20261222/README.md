# CP097 — current-source x86_64 guest regression

**Result: PASS, six fresh Ubuntu x86_64 QEMU TCG boots.**

- Full broker/seal/BPF initialization: 3/3.
- Guardian-backed task-free inventory cleanup: 3/3.
- Every cleanup log includes both `ZH081_X86_64_TASK_FREE_INVENTORY_CLEANUP_PASS` and `ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS`.

The test runner's default suite was corrected to stop invoking the older standalone `arm-success` fixture. That fixture predates mandatory Guardian enrollment and correctly fails current ARM policy with `ARM requires an active Guardian`. The current CP081/CP082 task-free cleanup fixture performs Guardian registration and a real ARM path; CP097 makes the x86 runner require both of its explicit markers.

## Scope

Kernel: Ubuntu 6.17.0-42-generic. Architecture: x86_64 guest under QEMU TCG (`q35`, `-cpu max`, 2 vCPUs). This proves the recorded guest behavior for full seal initialization and the tested 33-exit/two-supervisor inventory-retirement path on this emulated kernel image. It does not prove native x86 host execution, accelerated KVM, provider/hypervisor containment, broad kernel/distro coverage, physical power-loss durability or independent kernel/BPF/LSM review. ZH-015 and overall Zero Horizon remain PARTIAL.

## Files

- Six compressed serial logs, three per mode.
- `input-sha256.txt`: kernel, BPF guest, init and initramfs inputs plus per-run serial output hashes.
- `source-sha256.txt`: kernel and current x86 runner/static checker hashes.
- `SHA256SUMS`: integrity manifest.
