CP161-CP166 kernel-first integration evidence
Date: 2026-12-23/24
Architecture: disposable AArch64 QEMU guest on era

cp162/: supervisor pidfd verifier in three Guardian crash/failover modes.
cp164/: frozen FS-verity allow-map identity verification and Guardian cleanup,
        three AArch64 QEMU runs.
cp165/: real Zero Core owner adapter with supervisor/workload TASK_STORAGE,
        inventory, FS-verity allow-map and pidfd checks, three QEMU runs.
cp166/: owner-signed production broker manifest with separate measured
        supervisor; pre-ARM enforcing AppArmor + Landlock inheritance;
        owner-thread RPC verification; authenticated PUT/GET/LOCK; LOCK
        revocation kills and reaps the dedicated supervisor, three QEMU runs.
lifecycle-rpc/: ten full repeat logs for the strict lifecycle/RPC suite and
                empty GCC analyzer stderr logs.

The exact kernel, executable, ext4 image, initramfs and serial-log hashes
from each QEMU runner are retained in the per-checkpoint input-sha256.txt.
Compressed serial logs are retained here; large transient disk/initramfs
images are not duplicated into this repository bundle.
