# CP157 evidence bundle

Environment: era; Linux 7.0.0-1017-oracle; AArch64; GCC 13.3.0; Landlock ABI 8.

- strict-native.log: 18/18 lifecycle scenarios.
- repeat-1.log through repeat-10.log and repeat-summary.log: ten complete
  suite repeats passed.
- gcc-analyzer.log and gcc-analyzer-run.log: no analyzer diagnostics and
  18/18 scenarios.
- asan-ubsan-build.log and asan-ubsan-run.log: build passes and 17 applicable
  scenarios pass under the CP152 sanitizer compatibility configuration.
- production-aarch64-compile.log: production-style object compile passes.
- x86_64-cross-compile.log: cross-compilation passes; binary not executed on
  native x86 hardware.
- source-sha256.txt and SHA256SUMS: source/evidence checksums.
- git-diff-check.txt: clean diff whitespace check.

The suite demonstrates the bounded CP157 policy only on the stated AArch64
kernel. It does not qualify UDP, per-app private roots, production BPF
authority, hardware isolation or overall production readiness. The precise
policy and limitations are in docs/CP157-LANDLOCK-LIFECYCLE-POLICY.md.
