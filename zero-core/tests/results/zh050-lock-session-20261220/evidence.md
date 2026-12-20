# CP-050 LOCK/session revocation — QEMU evidence

**Date:** 2026-12-20
**Host:** era, AArch64, Linux 7.0.0-1017-oracle
**Base:** CP-049 integration baseline
**Scope:** production broker/owner authenticated guest path under QEMU TCG; test-only outer-runtime bypass remains enabled as in CP-047.

## Exact commands

    make -C zero-core bin/arcum-broker-test bin/arcum-owner-e2e-test broker-manifest-guest-tools
    E2E_RUNS=3 sh zero-core/scripts/run-broker-owner-manifest-e2e-guest.sh
      /tmp/zh015-bpf-command-custody-ownerlink/Image
      /tmp/zh037-e2e-final/run-1/root
      zero-core/tests/results/zh050-lock-session-20261220

## Results

- Affected broker and owner E2E binaries compiled successfully.
- The guest runner exited 0 for 3/3 fresh QEMU TCG boots.
- Every boot printed:
  - PASS same-session owner LOCK receipt
  - PASS same-channel protected request denied after LOCK
  - ZH050_SAME_CHANNEL_AFTER_LOCK_DENIED_PASS
  - state=GATED, seal=sealed, key_held=0
  - broker audit: owner-authenticated LOCK revoked the held data key
  - broker audit: owner session lease revoked on channel close generation=1
  - ZH042_PRODUCTION_BROKER_SIGNED_MANIFEST_E2E_PASS

The owner test attempted PUT name=after-lock pt=00 on the same authenticated socket after receiving the LOCK receipt. The attempt had to fail at transport/channel level. If the channel had remained live and returned even ERR locked, the test would have failed.

## Limitations

This is real in-guest broker/owner execution under QEMU TCG with the same test-only outer nested-KVM/Firecracker/jailer bypass used by CP-047. It does not prove hardware isolation, malicious host-root confidentiality, hardware attestation, physical power-loss behavior, or dynamic BPF TASK_STORAGE descendant revocation. The full test matrix was not rerun; only the affected binary builds and the focused guest test were run.

## Input and output hashes

See input-sha256.txt for the kernel, test binaries, guest helpers, library, per-run disk/initramfs inputs, and raw/compressed serial-log hashes. The three compressed serial logs are retained beside this file.

Retained compressed log SHA-256:

f7437d50659aaa33b757812a259ac58c195d28f86039368aad2e26890c3fd4e3  run-1.serial.log.gz
64153737d22d4dedc24687e25b2ade1e8419170bf1652ac1a9367a12df880442  run-2.serial.log.gz
be9058af7d10a2efc5f61461c5382624f5c646b122b2fe79ecc3041056dbb792  run-3.serial.log.gz
