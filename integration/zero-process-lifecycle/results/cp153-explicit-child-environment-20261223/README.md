# CP153 — explicit bounded child environment and argument vectors

Date: 2026-12-23
Host: era
Kernel: Linux 7.0.0-1017-oracle, AArch64
Compiler: GCC 13.3.0

## Change

The lifecycle launcher no longer falls back to the supervisor's ambient
environ when envp is NULL. Both argv and envp must be explicitly supplied and
are checked before executable opening or fork.

Limits:
- argv: at most 128 entries, 4 KiB per entry, 64 KiB aggregate including NULs.
- envp: at most 128 entries, 4 KiB per entry, 32 KiB aggregate including NULs.

Every environment entry must be a valid unique KEY=VALUE. Allowed names are
PATH, LANG, LC_ALL, TZ and APP_* only. Malformed keys, missing equals,
duplicate names, oversized vectors and unapproved variables are rejected
before a child is created. This denies common loader/runtime injection
variables such as LD_PRELOAD and LD_LIBRARY_PATH, as well as PYTHONPATH and
the ZP_TEST_* namespace. The test's inherited-FD fixture now uses the normal
APP_TEST_CLOSED_FD name.

The caller remains responsible for the semantic content of arguments and
APP_* values. This is a bounded name allowlist, not signed manifest parsing
or a complete application environment policy.

## Runtime regression

The new 16th test:
- rejects NULL envp and a missing argv[0];
- rejects LD_PRELOAD, PYTHONPATH and ZP_TEST_*;
- rejects malformed and missing-equals entries;
- rejects duplicate keys;
- rejects a 4-KiB-per-entry overflow, 128-entry count overflow and aggregate
  environment byte-budget overflow;
- rejects overlong argv entries and argv count overflow;
- proves every invalid input fails before fork and leaves member_count zero;
- sets a parent-only ZP_PARENT_SECRET, launches with explicit PATH/LANG/
  APP_PROFILE values, then proves the workload sees APP_PROFILE but not the
  parent-only sentinel.

The exact same policy is compiled in the normal test build and the
production-style source build. There is no test-only environment exception.

## Verification

- Clean strict native build/test: 16/16 lifecycle scenarios PASS.
- Ten consecutive full-suite repeats: 10/10 PASS.
- ASan + UBSan with leak detection: 15 applicable scenarios PASS. As in
  CP152, the sanitizer compatibility build omits only the process-creation
  deny entries and dedicated no-descendant test because the instrumented
  worker exits nonzero when that filter is applied. CP153's environment
  assertions are included in the sanitizer run.
- GCC 13.3.0 -fanalyzer: no diagnostics; analyzer-built normal-policy binary
  passes all 16 scenarios.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; binary inspected but
  not executed on native x86 hardware.
- Production-style AArch64 object compile without test macros: PASS.
- Source audit: no ambient environ symbol reference remains; no test-only
  environment namespace is compiled into the launcher.
- SHA-256 manifest: all retained evidence verifies.

## Evidence files

- targeted-test.log
- repeat-summary.log and repeat-1.log through repeat-10.log
- asan-ubsan.log
- gcc-analyzer.log and gcc-analyzer-run.log
- x86-cross-compile.log
- production-style-compile.log
- preprocessor-policy.log
- environment.txt, matrix.txt, source-sha256.txt
- SHA256SUMS

## Security boundary

CP153 changes only the isolated downstream userspace lifecycle prototype.
The enrollment and arm callbacks remain test stubs. No production BPF LSM,
arcum_seal_add_pid(), arcum_seal_arm(), broker, host policy, service or
running process was changed.

The launcher still accepts caller-selected arguments and approved APP_*
values from its trusted supervisor; it does not parse a signed app manifest,
set a private working directory, create namespaces/cgroups, enforce a full
syscall allowlist or provide workload-specific Landlock rules. The executable
FD pins an inode but not immutable file bytes. Production requires trusted
measured-exec enforcement and the kernel-owned group admission contract.
ZH-015 and overall Zero Horizon remain PARTIAL.
