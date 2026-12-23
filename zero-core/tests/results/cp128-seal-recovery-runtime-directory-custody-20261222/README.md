# CP128 evidence — seal-recovery runtime-directory custody

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 full native recovery test runs; ASan+UBSan pass.
- **Policy:** runtime path must open as a real directory, owner equals effective service UID, no group/world permission bits, final component no-follow.
- **Negative controls:** mode 0755 rejected by read and begin with EPERM; symlinked runtime-directory path rejected by read and begin.
- **Retained tests:** five 16-process recovery-generation races; owner-proof gating; generation rollover; Guardian-loss terminal transition; CRC/sequence/transition tampering; truncated journal; hardlink; FIFO leaf; unsafe file mode.
- **Verdict:** PASS for named directory custody checks.
- **Boundary:** no protection from privileged host-root or parent-path replacement; no provider snapshot rollback, physical power-loss or hardware anti-rollback.

See repeated-test.log, sanitizer.log, source-sha256.txt and SHA256SUMS.
