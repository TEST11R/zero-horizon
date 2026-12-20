# Zero-Horizon Checkpoint — ZH-CP-041 (recovery journal write-fault qualification)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Worktree: /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
Branch: work/zh041-recovery-lifecycle-qualification
Parent: ZH-CP-039 (650c8fea24b225230fdc916702b3cbcc491cf497)

CP-041 adds write-fault injection to the durable seal recovery journal and
updates its contract to reflect the broker recovery flow already tested by
CP-038/039.

## New fault-injection evidence

- Short pwrite after seven bytes: API returns EIO; subsequent read detects
  the partial trailing record and fails closed.
- fsync failure after a complete ARMING record write: API returns EIO; the
  record may nevertheless be visible. The test verifies that it remains
  ARMING and must be treated as an interrupted session requiring fresh owner
  proof. No code assumes an fsync error means the record was not written.

## Regression evidence

- arcum-seal-recovery-test: PASS.
- arcum-seal-recovery-fault-test: PASS.
- Full AArch64 make test-portable: PASS.
- git diff --check: PASS.

## Existing broker/owner recovery guest evidence (CP-039)

Seven fresh Oracle 7.0.0-1017 AArch64 QEMU TCG boots passed:
- Three clean generation-1 sessions reached KEY_HELD and completed authenticated
  same-channel PUT/GET.
- Three interrupted ARMED generation-1 sessions required fresh owner proof,
  advanced to generation 2, reached KEY_HELD, and completed PUT/GET.
- One corrupt journal was rejected before listener creation and BPF attachment.

## Limits and remaining work

Fault injection does not replace physical crash/power-loss tests. No test here
cuts power to a persistent block device or qualifies storage-controller cache
flush semantics. The journal remains host-local and can be rolled back by
host root or a provider hypervisor; it is not a trusted anti-rollback root.
Independent storage/kernel review remains open.

ZH-015 remains PARTIAL. No ordinary-host arming, production deployment, push,
or shared integration checkout modification occurred.
