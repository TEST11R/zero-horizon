# CP128 — seal-recovery runtime-directory custody

## Existing policy

The recovery journal opens the runtime path with O_DIRECTORY|O_NOFOLLOW,
then checks the opened directory descriptor with fstat. The object must be
a real directory, owned by the effective service UID, with no group/world
permission bits. The journal leaf is opened relative to that directory and
separately checked for regular-file type, owner, single link, private mode,
and bounded aligned size.

## Negative controls

The recovery test now proves:
1. A runtime directory changed from 0700 to 0755 is refused by both
   arcum_seal_recovery_read() and arcum_seal_recovery_begin(), with EPERM.
2. After restoring 0700, a symlinked runtime path to the same directory is
   refused by both APIs.

Three complete native recovery-test runs pass. Each run includes five races
of 16 processes contending to begin the same next generation, ordered
transitions, owner-proof gating, Guardian-loss terminal state, CRC and
sequence tampering, truncated record, hardlink, FIFO leaf and unsafe file
mode controls. The same test passes ASan+UBSan.

## Boundary

This covers effective-UID/mode checks and the final path component. It does
not defend against privileged host root replacing parent components or
mutating an already-open directory inode. It provides no provider snapshot
rollback, physical power-loss/controller-cache or hardware anti-rollback
qualification.
