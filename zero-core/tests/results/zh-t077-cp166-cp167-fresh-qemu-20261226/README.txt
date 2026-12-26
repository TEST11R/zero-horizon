ZH-T077 fresh CP166/CP167 AArch64 QEMU TCG matrix
Date: 2026-12-26 IST
Kernel: Oracle 7.0.0-1017 AArch64; SHA256 is recorded in input-sha256.txt.
Runner: zero-core/scripts/run-broker-owner-manifest-e2e-guest.sh
Runs: 3/3 fresh disposable QEMU TCG boots.
Each run passed the production signed-manifest broker/supervisor E2E,
post-LOCK same-channel denial, LOCK-channel negative matrix, measured
APP_SPAWN, live APP_QUERY, owner-mediated pidfd APP_STOP, stopped APP_QUERY,
and supervisor non-dispatchability. No kernel panic/BUG/workqueue warning
signature was found. This is QEMU TCG evidence, not native KVM or hardware.
The compressed serial logs and input SHA ledger are retained. Temporary
verity ext4/initramfs images were hashed but not copied into this bundle.
