# Optional native Auth toolchain — isolated ERA qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Exact source 41f936b07bcd4a4e19aeb707c797458df52b4d69, tree a5d89c6dca4384abf0b9442e3468bad488a75fb7. This is an independent work branch.
The native Auth path pinned to Arcum Auth 3e6a50db93b90d0cf4be65fd185073a313152e52
requires Rust 1.95.0 stable for if-let match guards in its original source
(official Rust 1.95 release, 2026-04-16). Do not patch the canonical dependency
or silently refresh an altered vendor checksum. Ordinary Mini Horizon, Terminal
and external-auth build-only paths keep their existing versions.

Actual tests on ERA:
- Initial synthetic fixture accidentally overrode unittest.TestCase.run;
  no test ran. Corrected only the helper/call sites in 41f936b07bcd4a4e19aeb707c797458df52b4d69.
- Seven Python synthetic tests passed, zero failures; shell syntax passed.
- Actual direct installed Rust/Cargo 1.95.0 selected from the private lab
  toolchain. Actual existing 1.89 was refused (exit 2) before fixture setup.
- No global toolchain, source pin, Auth source, locked dependency or live
  service was modified by the preflight.

Five-file verified evidence manifest SHA-256:
54c22849759c94da132ebb7a3b620b4058e4a98bc04cd0312e1c66a6a6ef0226.
The independent E5 CPU/logout runtime qualification is a separate branch
and remains unqualified here. This is not a final candidate or activation.
