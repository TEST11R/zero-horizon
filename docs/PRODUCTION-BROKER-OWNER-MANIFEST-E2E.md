# Production broker + owner-signed fs-verity manifest QEMU pilot — ZH-CP-042

## Scope

CP-042 closes the broker-level gap left by CP-040's isolated shared-helper
guest test. This pilot boots the actual broker and owner test executables in
a disposable AArch64 QEMU guest, creates a fresh owner identity and encrypted
volume, enables fs-verity on an executable stored on a separate ext4 block
device, and creates the signed manifest through the real owner CLI.

The production broker is launched with --exec-manifest. It reads the
Ed25519 owner key pinned in the encrypted volume header, verifies the
manifest, re-measures the named fs-verity executable, and enrolls the
same open descriptor in the BPF measured-execution allow map before adding
its broker task to TASK_STORAGE or accepting owner authorization.

## What each fresh boot exercises

1. The guest mounts the disposable ext4 -O verity volume and enables
   SHA-256 fs-verity on the approved executable using FS_IOC_ENABLE_VERITY.
2. The owner client generates a fresh Ed25519/X25519 identity.
3. The actual broker init command creates the encrypted volume with those
   owner public keys.
4. The actual owner CLI manifest-create signs the executable measurement.
5. The actual broker test binary starts in production profile with
   --exec-manifest; the startup log must report
   owner-signed measured-exec manifest accepted entries=1.
6. The actual owner client completes the pinned mutual handshake and signed
   session lease; the broker promotes its pending supervisor record, arms
   BPF, verifies AppArmor enforcement, installs Landlock and seccomp, and
   retains the released key.
7. The same authenticated owner channel completes the existing post-unlock
   object PUT/GET round-trip.

## Runtime evidence

Three independent fresh QEMU TCG boots passed on the Oracle
7.0.0-1017 AArch64 kernel. Every boot emitted
ZH042_PRODUCTION_BROKER_SIGNED_MANIFEST_E2E_PASS.

Evidence:
- zero-core/tests/results/oracle-1017-zh042-broker-manifest-e2e-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/oracle-1017-zh042-broker-manifest-e2e-input-sha256.txt

The kernel image was an accessible copy of the exact Oracle 7.0.0-1017 build;
its SHA-256 was recorded in the input manifest. The protected /boot image
was not modified or permission-adjusted.

## Test boundary

This is a complete broker/owner + signed-manifest integration pilot, but it
is not a normal production runtime qualification. The test-only
--e2e-production-test option bypasses only the guest's nested KVM,
Firecracker and jailer availability checks. The broker still requires and
uses secretmem, BPF LSM, BTF, AppArmor, Landlock, the pinned owner key,
the signed manifest and the real owner session. The test does not establish
hardware attestation, provider/hypervisor-root confidentiality, or
production key release outside the disposable guest.

No ordinary-host arming, deployment, push or shared integration checkout
modification occurred.
