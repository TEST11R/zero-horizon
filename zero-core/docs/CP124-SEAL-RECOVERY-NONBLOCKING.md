# CP124 — seal-recovery journal nonblocking FIFO refusal

## Change

The seal-recovery journal opens its log relative to the validated runtime
directory. The open flags now include O_NONBLOCK in addition to O_RDWR,
O_CREAT, O_CLOEXEC and O_NOFOLLOW. Regular files behave unchanged; a FIFO or
other non-regular leaf is opened without waiting for a peer and is then
rejected by the existing fstat regular-file/owner/mode/link/size checks.

## Test

The seal recovery test creates and exercises a real ordered recovery journal,
then removes its leaf and creates a FIFO at the same path. Both
arcum_seal_recovery_read() and arcum_seal_recovery_begin() must refuse it.
Three complete test runs pass under a 10-second timeout.

The complete regression retains five races of 16 independent processes
trying to begin generation 2 from the same generation-1 recovered state.
Each race produces exactly one durable PREPARING winner and 15 rejected
conflicts. It also exercises owner-proof completion gating, generation
rollover, Guardian-loss terminal transitions, CRC/sequence/transition
tampering, truncated records, hardlinks and unsafe modes.

An ASan+UBSan build of the same test passes.

## Boundary

This qualifies FIFO substitution only. It does not prove all device drivers
are side-effect free to open or protect the local journal against privileged
host root/provider rollback. No physical power-loss/controller-cache
durability or hardware anti-rollback is implied.
