# ZH-CP-053 — signed supervisor expiry and deadline-bound task admission

Date: 2026-12-20
Host: era, AArch64, Linux 7.0.0-1017-oracle
Branch: work/zh050-lock-witness-authority
Base: CP-052 / 89a2827818fbc551fdf2f34fb056db3ca50c138e

## Implemented

- Owner-signed supervisor session transcript upgraded to v2 and binds a fixed 24-hour TTL. Broker validates the signature, derives an absolute CLOCK_MONOTONIC expiry and rejects overflow, zero and expired values.
- TASK_STORAGE record expanded to 48 bytes; hand-built BTF describes lease_expires_ns at byte offset 40.
- Production task_alloc BPF hook reads the deadline, calls bpf_ktime_get_ns(), rejects at now >= expiry, re-fetches TASK_STORAGE after helper pointer invalidation, revalidates the exact deadline/group/generation/policy and copies the immutable expiry to child workload records.
- Broker command loop checks lease validity before and after receive. The production receive path now uses arcum_channel_socket_recv_until: header and encrypted body share one absolute CLOCK_MONOTONIC deadline. poll + MSG_DONTWAIT bounds idle and slow partial frames; any timeout/truncation clears channel state. Broker expiry is fail-closed and wipes the held key.
- Supervisor lease duplicate authorization requires the same digest cookie and the same expiry.

## Validation

- make -C zero-core test-portable: PASS, including owner key lease, supervisor lease deadline boundary and signed handshake.
- arcum-channel-socket-test: PASS for normal two-way frames, valid frame before deadline, already-expired idle receive, partial-frame absolute expiry, truncated, oversized and tampered frames.
- python3 zero-core/scripts/check-bpf-command-custody.py: PASS. Source checker asserts the BTF/task_alloc deadline, pointer refresh/inheritance, broker deadline checks and absolute-deadline transport.
- Final production BPF guest matrix: 9/9 fresh AArch64 QEMU TCG boots — full-seal-init 3/3, arm-success 3/3, lease-expiry 3/3.
- Final signed-manifest broker/owner guest: 3/3 fresh AArch64 QEMU TCG boots. Each run also passed the CP-051 same-channel-after-LOCK denial marker and ended GATED, seal=sealed, key_held=0.
- Broker, owner, BPF command-policy and measured-exec guest targets compiled.
- make -C zero-core all: PASS on native AArch64.
- make -C zero-core BIN=bin-x86 CC=x86_64-linux-gnu-gcc all: PASS (x86-64 compile-only).

## Limits

This is fixed-expiry / deny-new-task, not full dynamic group revocation. It prevents new descendants after the deadline and causes broker key/channel teardown when expiry is observed. It does not proactively terminate or otherwise revoke already-running descendants, and it does not implement lease renewal or dynamic TASK_STORAGE revocation/cleanup.

QEMU TCG is not hardware isolation, host-root confidentiality, host attestation, production KVM/Firecracker/jailer or physical power-loss evidence. The broker-owner guest retains CP-047's test-only outer nested-KVM/Firecracker/jailer bypass. No production deployment, data mutation, main merge or ordinary-host Zero arming occurred.

Still open: proactive bounded descendant teardown, owner death/restart and durable generation/revocation floor, lease renewal, disconnect/receipt/replay/concurrency races, task_free/exit/reap/PID-reuse/namespace/high-fan-in races, trusted host/provider anti-rollback, physical power-loss, normal production outer runtime/attestation, native x86 host and independent kernel/BPF review. ZH-015 remains PARTIAL.

## Retained compressed serial evidence SHA-256

adbc9c8374955f66e35733d869442c132f86c039dd97b285ef85e0ff65859e53  final-bpf/arm-success-run-1/serial.log.gz
80bc2b1452f37f10b88389ec29ce86ae9c3a427bb78d3e4d8ece45bbe8ae0d29  final-bpf/arm-success-run-2/serial.log.gz
dfbab2e2bc4a84a545428d886b68918103a0817e63bee81ea3c850e44ea30016  final-bpf/arm-success-run-3/serial.log.gz
25e38d6250142df4a7f97a30abfb1d6505c104a3188c8ab26b296782d0dc2b68  final-bpf/full-seal-init-run-1/serial.log.gz
a64a54443b59f999f0366aec021c4bf8990a4f940cb2e5002107cf63997bf01a  final-bpf/full-seal-init-run-2/serial.log.gz
ff5e0eb9612aa6038bd0ab43c5211581e3b3a0d7569e686c8be0550b185b0f7c  final-bpf/full-seal-init-run-3/serial.log.gz
a4860ebb0853ae9f746b8c7dac405d7a5d4ece56568440a5ec42ffeca2182f85  final-bpf/lease-expiry-run-1/serial.log.gz
e58c709e669238f1776e22178f874b8f9cbed44e592cb5a19c360b5eb06cc319  final-bpf/lease-expiry-run-2/serial.log.gz
85fb5922283f8e8d913535ced5987c7ee6fd093c5a2e0157e3b40f2a6004f797  final-bpf/lease-expiry-run-3/serial.log.gz
972ca0f67cf287328c6b56d3b8c9babc6ac585d11c165d5258b843de0481aa5b  final-broker-owner/run-1/serial.log.gz
3f464827b12352821a7e8a4c322f9d8f6dffd2e0152b0688c4b74d6cd7f130b6  final-broker-owner/run-2/serial.log.gz
03438821f1f115d65765a7a61f5bd55ba0259c2787d4db2e79547202a203f5b4  final-broker-owner/run-3/serial.log.gz
