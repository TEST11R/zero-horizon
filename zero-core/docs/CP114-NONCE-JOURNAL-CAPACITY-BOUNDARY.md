# CP114 — nonce journal 8 MiB capacity boundary

## Scope

The nonce journal has a fixed 8 MiB upper bound and records are exactly 65
bytes. The test verifies behavior at the largest record-aligned size below the
bound and immediately above it.

## Qualified cases

- A valid journal of 8,388,575 bytes (the largest 65-byte multiple below
  8,388,608) is read successfully by the production reader.
- The production writer refuses another 65-byte record and leaves the file
  size unchanged.
- After one additional valid record is appended by the test fixture, the
  resulting aligned file exceeds 8 MiB; both production reader and writer
  reject it.

Three consecutive native runs passed. CP112 and CP113 process-crash and
short-write cases remain in the same fault-test binary.

## Boundary

CP114 verifies the existing size guard only. It does not implement compaction,
rotation or safe recovery from a full journal. It does not prove physical
power-loss durability or hostile host-root/provider anti-rollback.
ZH-015 and overall Zero Horizon remain PARTIAL.
