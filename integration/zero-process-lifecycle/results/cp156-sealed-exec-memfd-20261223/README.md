# CP156 evidence — sealed executable memfd snapshot

Environment:
- Host: era
- Kernel: Linux 7.0.0-1017-oracle
- Architecture: AArch64
- Compiler: GCC 13.3.0

Results:
- strict-native.log — 17/17 lifecycle scenarios pass;
- repeat-summary.log and repeat-1.log through repeat-10.log — 10/10 full
  repeat runs pass;
- gcc-analyzer.log — analyzer build clean;
- gcc-analyzer-run.log — 17/17 scenarios pass;
- asan-ubsan-run.log — 16 applicable scenarios pass under the CP152
  sanitizer compatibility policy;
- production-aarch64-compile.log — production-style object compile passes;
- x86_64-cross-compile.log — cross-build passes; the binary was not executed;
- source-sha256.txt and SHA256SUMS — source and retained evidence checksums.

The suite proves this bounded snapshot mechanism on the stated AArch64
environment. It does not prove source authenticity, a signed measurement,
production BPF authorization, native x86 runtime or overall production
security. See docs/CP156-SEALED-EXECUTABLE-SNAPSHOT.md for the full boundary.
