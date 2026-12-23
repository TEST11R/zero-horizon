# CP158 evidence bundle

Environment: era; Linux 7.0.0-1017-oracle; AArch64; GCC 13.3.0; Landlock ABI 8.

- strict-native.log: 19/19 lifecycle scenarios.
- repeat-1.log through repeat-10.log and repeat-summary.log: ten full repeats.
- gcc-analyzer.log and gcc-analyzer-run.log: no diagnostics and 19/19 tests.
- asan-ubsan-build.log and asan-ubsan-run.log: 18 applicable scenarios under
  the CP152 sanitizer compatibility configuration.
- production-aarch64-compile.log: production-style object compile passes.
- x86_64-cross-compile.log: x86-64 cross-build passes; not run natively.
- source-sha256.txt and SHA256SUMS: source/evidence checksums.
- git-diff-check.txt: final diff check.

The workload regression confirms the shared gate mapping is absent from
/proc/self/maps after exec. This is scoped userspace prototype evidence only;
it does not qualify production kernel admission or full platform security.
