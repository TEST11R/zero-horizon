# CP114 — host and release-gate audit (2026-12-22)

## Current Zero-Horizon source state

- Repository: TEST11R/zero-horizon
- Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
- Pushed CP114 baseline HEAD: 0078d416c4737908023f238f7a6a22f832c856ce
- CP112, CP113 and CP114 are committed and pushed in order.
- Zero Core portable/full build, native process-lifecycle, exact BPF command-enum, source-custody and Mini Horizon CI checks pass at CP114.
- Separate Mini Horizon recovered-client process test: 1/1 passed.
- No main merge, PR creation or production deployment was made.

## Host facts observed

- Host: era, AArch64, Linux 7.0.0-1017-oracle.
- Present: qemu-system-aarch64.
- Absent: /dev/kvm, /dev/tpm0, /dev/tpmrm0, firecracker, /usr/bin/bwrap.

Consequences: QEMU TCG and native software regression evidence are available. Native KVM/Firecracker/jailer qualification and hardware TPM anti-rollback are not available on this host. The Bubblewrap provider-isolation preflight stopped because /usr/bin/bwrap was missing. The isolated-peer runner built its checked-in inert fixture but could not launch it because its prlimit-wrapped Bubblewrap child was unavailable. No isolation bypass was attempted.

## SSDB integration status

The separate Batch 402 review branch (work/ssdb-append-only-typed-grants, HEAD 9576d4c) was tested with the Mini Horizon Batch 402 runner:

- 190 source files matched the experimental pin.
- Protocol-parity checks passed.
- Three restart-only tests passed: enrolled client scope isolation; separate durable launch intent/outcome rows; and precommit restore not authorizing replay.
- Temporary live-service suite: 6 passed, 2 ignored. The ignored cases explicitly require the strict Bubblewrap provider lab.
- Full SSDB Batch 402 workspace cargo test --locked --offline --workspace: PASS under Rust 1.89. Formatting, strict Clippy (-D warnings) and optimized release build: PASS. Several tests remain explicitly ignored for distinct UID, syscall fault injection, PostgreSQL or Bubblewrap prerequisites.

This does not close production SSDB publisher custody, managed service restart/restore under the canonical production host, independent ordinary-grant-resistant witness publication, or anti-rollback. The primary canonical SSDB commit 8cf908cdb58191fc8eaae2d98c18da84b4f1ba90 was not present in the local clones checked; an SSH fetch attempt was denied by GitHub public-key authentication. The Batch 402 branch remains experimental and must not be silently substituted for the canonical pin.

## Remaining acceptance gates

1. Native KVM/Firecracker/jailer launch and production image qualification on a supported host.
2. Hardware-backed monotonic anti-rollback, physical power-removal/controller-cache-loss tests and provider snapshot rollback tests.
3. Strict Bubblewrap provider isolation and the two ignored SSDB isolated-provider cases on a host with the required isolation tool and kernel support.
4. Independent kernel/BPF/LSM review and the wider x86_64/distro/filesystem/compiler matrix.
5. Post-ARM Guardian restart/re-enrollment and durable reconstruction without stale-generation resurrection.
6. Canonical SSDB publisher custody and managed service lifecycle; canonical Auth/AMF integration; ANP only for remote/federated execution.
7. Zero-managed Mini Horizon process/IPC composition and Terminal V4 authenticated pilot with real tenant/ship/device authority.
8. Signed production release/update/rollback, off-host backup, incident response and operator runbooks.

These are not paperwork-only milestones. They require hardware, authoritative services/credentials, independent reviewers or production-owned environments that are not available in the current host session. Zero Horizon remains PARTIAL, not production-complete.
