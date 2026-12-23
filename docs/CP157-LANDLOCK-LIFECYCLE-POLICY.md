# CP157 — Landlock filesystem and TCP policy for the lifecycle prototype

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Host: era, Linux 7.0.0-1017-oracle, AArch64, GCC 13.3.0
Landlock ABI: 8

## Implementation

The isolated lifecycle child now installs a Landlock ruleset after descriptor
cleanup, resource limits, and cwd/umask setup, but before it reports
CHILD_READY. The launcher requires Landlock ABI >= 4 and fails closed if the
ruleset or any required path rule cannot be installed.

Handled filesystem rights include execute, read/write file, directory read,
remove, make, REFER and TRUNCATE (where supported by the ABI). Rules grant:

- /usr, /lib, /lib64, /bin and /sbin: read/execute only;
- /etc: read-file/read-directory only;
- /proc/self: read-file/read-directory/execute;
- /tmp: read-file/read-directory/write-file/create-regular-file only.

No Landlock network rule grants permissions for TCP bind or connect, so both
operations are denied under ABI >= 4. The test worker confirms bind() and
connect() return EACCES.

The child closes every inherited descriptor except its sealed executable
memfd and the status channel before creating Landlock rules. The shared gate
remains mapped, so the inherited gate FD and all parent-held pidfds/status
channels can be closed. This was required to preserve the 32-member group
limit under RLIMIT_NOFILE=64 and improves descriptor custody.

## Compatibility finding

On the tested kernel, Landlock cannot add a PATH_BENEATH rule directly to an
anonymous MFD_EXEC memfd: the kernel returns EBADFD, including when an O_PATH
alias is opened through /proc/self/fd. A separate execveat(AT_EMPTY_PATH)
probe demonstrated that the sealed memfd can be executed after Landlock is
restricted when /proc/self is granted EXECUTE. CP157 uses that verified
compatibility path and records it explicitly.

## Regression coverage

A new lifecycle worker proves all of the following after the group release:

1. /etc/os-release remains readable;
2. the normal /tmp marker can be created and written;
3. a file in /dev/shm that is readable to the parent under ordinary DAC
   permissions cannot be opened by the child for reading or writing;
4. TCP bind() is rejected with EACCES; and
5. TCP connect() is rejected with EACCES.

The existing 32-member maximum-capacity test also passes after the inherited
FD cleanup change.

## Verification on era

- Landlock ABI query: 8.
- Strict native lifecycle suite: 18/18 PASS.
- Ten full repeat runs: 10/10 PASS.
- GCC 13.3.0 -fanalyzer: no diagnostics; analyzer binary passes all 18.
- ASan + UBSan with leak detection: 17 applicable scenarios PASS. The
  CP152 compatibility build omits the no-descendant seccomp entries and
  dedicated process-creation test because the instrumented worker exits
  nonzero under that filter.
- Production-style AArch64 object compile without test-only macros: PASS.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; not executed on native
  x86 hardware.
- git diff --check: PASS.
- Evidence and hashes: integration/zero-process-lifecycle/results/
  cp157-landlock-filesystem-policy-20261223/.

## Explicit security boundaries

CP157 is a fail-closed, bounded prototype policy, not a production sandbox:

- /tmp is a shared filesystem scratch area with a narrow rights set, not a
  per-application/per-tenant private writable root. Other readable /tmp
  content may still be visible. Production must provide a dedicated private
  scratch hierarchy and reviewed per-app path grants.
- /proc/self receives EXECUTE to allow execveat of the sealed memfd because
  Landlock cannot attach a rule directly to that anonymous memfd on this
  kernel. This is a deliberate compatibility exception; it is not a
  cryptographic executable-identity check.
- Network coverage is TCP bind/connect only. UDP, raw sockets, AF_UNIX and
  inherited or brokered network capabilities are not qualified by CP157.
- Landlock does not replace seccomp, namespaces, cgroups, device policy,
  mount isolation or a complete syscall allowlist. Device ioctl/metadata
  surfaces and paths not explicitly tested are not claimed contained.
- The runtime path list is a host-specific prototype baseline. It must be
  reviewed against the final image's dynamic loader, locale, timezone, CA
  roots, NSS, application data and provider needs.
- Enrollment and arm callbacks remain test stubs; no production BPF LSM,
  Zero Core, broker or service policy was changed.

CP157 is VALIDATED only for this scoped lifecycle prototype and stated host.
ZH-015 and overall Zero Horizon remain PARTIAL.
