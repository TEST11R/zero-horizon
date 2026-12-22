# CP087 — stale BPF pin namespace recovery denial

## Contract

The production seal initializer must not adopt a pre-existing /sys/fs/bpf/arcum directory. A pre-existing namespace may contain stale pins from an older broker generation or may be owned by a concurrent initializer. Even an empty directory is not enough to prove current-generation ownership.

arcum_seal_init() now claims a new namespace before loading BTF or creating any BPF objects. It uses exclusive mkdir(0700), verifies the resulting directory with O_NOFOLLOW, checks owner/mode and bpffs filesystem type, and confirms the directory is empty. Any pre-existing path is rejected with EEXIST. The guard never unlinks, replaces, reads/adopts, or otherwise mutates old BPF pins.

## Acceptance

- A real stale BPF map pin survives the rejected initialization and retains its original map value.
- An empty but pre-existing namespace is also rejected.
- The production source-custody checker verifies ordering before BTF/BPF initialization and forbids stale-object cleanup/adoption in the guard.
- Three fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG boots pass.
- Full Zero build/portable suite, native lifecycle suite and exact BPF UAPI enum check pass.

Evidence: zero-core/tests/results/cp087-stale-bpf-pin-recovery-20261222/.

## Boundary

This is not proof of real reboot reconstruction or a general recovery service. It intentionally chooses fail-closed refusal over trying to identify and delete stale BPF objects. Post-ARM Guardian restart/re-enrollment, real-reboot map/link reconstruction, anti-rollback, physical power loss, native hardware/runtime and independent kernel/BPF/LSM review remain open. ZH-015 is still PARTIAL.
