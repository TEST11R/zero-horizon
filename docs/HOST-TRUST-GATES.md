# Arcum Zero — hostile-host security gates (T-098–T-100)

**Status: NOT HOST-CONFIDENTIAL.** This document separates what was
observed from what has not been verified. It is not a permission to deploy
owner secrets or active plaintext on an untrusted ordinary VPS.

## Three boundaries that must never be conflated

| Boundary | Actual evidence | What it does NOT establish |
| --- | --- | --- |
| Authenticated guest application path | T-096 real Debian 6.1: signed object PUT and GET round-trip, wrong pin rejected, AppArmor enforce, broker alive | The external VM host cannot inspect guest memory |
| Same-guest root versus BPF LSM | T-097: root opened link by ID; BPF_LINK_DETACH -> ENOTSUP (95), BPF_LINK_UPDATE -> EINVAL (22), ptrace remained denied | Link lifetime after original holder closes fd, protection on other kernel versions, or security against VM host root |
| Independent owner custody | T-096 keygen succeeded in `/owner` on the guest; owner-private files are part of the guest fixture | Private owner key resides on an independent trusted machine; no plaintext survives host inspection |

In `src/seal.c`, the BPF **maps** are frozen and optionally pinned;
the **links** are kept by the owner process file descriptors. Map freeze
does not protect link ownership. In `src/broker.c`, confidential guest
memory from the outer hypervisor is not supplied by guest LSM, AppArmor,
Landlock or `memfd_secret`.

## T-098 — unpinned link owner FD lifetime

**Not run on a real guest.** Build `bin/arcum-link-lifetime-guest` as a
static test binary using `make`. Boot it **as PID 1** in a disposable
Debian guest with `arcum.link_lifetime_disposable=1` in the kernel cmdline
and `--disposable-pid1` as its argument. Do not run it on a live broker.

The test requires preseal root ptrace success, LSM-sealed `EPERM/EACCES`,
and then deliberately drops **its own** ptrace/kill link descriptors.
It emits `LINK_LIFETIME_RESULT`. On the builder's host:

```sh
python3 scripts/verify-link-lifetime-t098.py guest-t098.log
```

An observed restored ptrace is **EXPOSED / failure (exit 1)**.
Still-denied ptrace is **INCONCLUSIVE (77)**, not PASS.
No real `LINK_LIFETIME_RESULT` exists at this checkpoint.

## T-099 — pinning vs separate guest-root unpinning

**Not run on a real guest.** Build `bin/arcum-link-pin-unpin-guest`.
Boot it **as PID 1** in a separate disposable guest with
`arcum.link_pin_disposable=1` in the kernel cmdline and
`--disposable-pid1` as its argument. Never execute this test on
a production shared kernel or VPS.

The test checks `bpffs` is truly mounted, attaches its own BPF LSM
programs, verifies root ptrace is denied, pins both links, closes the
owner-held fds, and checks pinning preserved the link and denial.
A **different guest-root process** subsequently unlinks both pins;
the test probes ptrace again and emits `LINK_PIN_RESULT`. On host:

```sh
python3 scripts/verify-link-pin-t099.py guest-t099.log
```

An observed ability to remove the link and regain ptrace is **EXPOSED**.
An inability to pin/unpin or a still-denied ptrace is **BLOCKED or
INCONCLUSIVE**, never a security PASS. Link pinning may survive owner
process death, but root who can unlink a bpffs path can remove that
reference. It is an availability measure, not a host-root trust boundary.

Linux BPF documentation:
https://docs.kernel.org/userspace-api/ebpf/syscall.html

## T-100 — separate the owner from the guest

The T-096 harness runs `arcum-owner keygen --out /owner` **inside
the guest**. `0700` on `/owner` protects against ordinary guest users,
not a malicious provider who owns the guest disk or virtual machine.

The updated guest harness emits `OWNER_CUSTODY_RESULT`, including actual
private-file presence determined by `lstat`, and never prints key bytes.
Use `python3 scripts/verify-owner-custody-t100.py guest-t100.log`
against a fresh guest console trace. Owner keys present on guest yield
**EXPOSED**. Absent keys without independent proof yield **INCONCLUSIVE**.
The old T-096 log predates this new record and cannot count as a T-100 run.

The intended architecture must keep Ed25519 and X25519 owner private keys,
trusted volume header, and pin/measurement policy on a **separate
owner-controlled machine**. The VPS receives public identities, encrypted
objects, and an authenticated transport only. Avoid remote key copying.

## Host memory confidentiality is a separate mandatory hardware gate

On ordinary KVM, the host controls guest physical memory and can inspect
it irrespective of BPF LSM or guest root permission checks. Firecracker's
jailer is primarily a VMM process isolation mechanism, **not** a hardware
barrier preventing the host from inspecting guest RAM.

For a HOST-CONFIDENTIAL claim, Arcum needs an explicitly supported
confidential-VM technology such as **AMD SEV-SNP or Intel TDX**, with an
owner-controlled attestation verifier before releasing secrets. Design
requirements include:

1. Fresh nonce/challenge from the independent owner, quote bound to the
   owner session's ephemeral public key and approved VM image.
2. Genuine TEE quote/report signature and certificate-chain verification
   against trusted hardware vendor roots, with revocation/TCB policy.
3. Measurement policy validating boot kernel, initrd, workload and
   relevant guest configuration as supported by the TEE.
4. Rejection of stale/replayed quotes, quote/key mismatch, unsupported
   platform, unapproved security version or missing collateral.
5. Encrypted session key release only after the verifier approves the
   quote, with a clear guest/private/shared memory threat model.
6. Separate runtime tests for malicious host, exposed shared memory,
   guest termination, rollback and denial-of-service limitations.

A JSON self-report (`"tee":true`), the existence of `/dev/kvm`, and
a signed handshake with a broker whose private key exists in ordinary
guest RAM do **not** satisfy this gate. No trusted quote verifier or
owner session-bound key release exists in this branch today.

Kernel references:
https://www.kernel.org/doc/html/latest/arch/x86/tdx.html
https://ubuntu.com/server/docs/how-to/virtualisation/sev-snp/

## Release policy

- T-096 may be marked **functional guest path PASS**.
- T-097 remains **observed syscall denial, inconclusive for link lifetime**.
- T-098/T-099 remain **NOT RUN in disposable guest** until exact serial
  logs are available; local syntax/evaluator checks are preflight only.
- T-100 remains **NOT RUN as guest evidence** until fresh custody record.
- **Never** label Arcum's current software-only ordinary VPS deployment
  `host-confidential` or release host-protected owner secrets merely
  because guest root ptrace was denied.
