# Arcum Zero architecture portability and security gates

**Status:** AArch64 build qualification PARTIAL; AArch64 production sealing NOT SUPPORTED.
**Last checked:** 2026-12-19 on `era` (AArch64, Ubuntu 24.04, Linux 7.0.0-1017-oracle, GCC 13.3.0).

## Architecture matrix

| Area | x86-64 | AArch64 | Meaning |
|---|---|---|---|
| AES-GCM | AES-NI path compiled; software fallback retained | Existing software AES path compiled and tested | AArch64 strict compile and AEAD-backed volume-index tamper test passed. x86 runtime was not re-run in this pass. |
| Zero Core `make all` | Existing native target | **PASS** after architecture guards | Build success does not mean arming support. |
| `make test-portable` | Prior x86 cross-build evidence; native runtime not repeated here | **PASS** | This suite excludes privileged platform/security qualification. |
| KVM smoke payload | x86 machine-code payload | **SKIPPED / ENOTSUP** | The current probe configures x86 KVM registers and executes x86 opcodes. A native ARM64 KVM probe is not implemented. |
| Existing-task blindfold and BPF-link FD revocation | x86-64 ptrace register injection | **FAIL-CLOSED / ENOTSUP** | Do not skip these operations and proceed to arm. AArch64 register and syscall injection is not implemented. |
| Red-team register/XMM scanner | x86-64 only | **UNSUPPORTED / exit 77** | The current scanner reads x86 GPR/XMM state and uses x86 syscall injection. It is not an AArch64 visibility scanner. |
| Production Zero seal | x86-64 path requires its own qualification | **NOT SUPPORTED** | No AArch64 production arming or host-confidentiality claim is permitted. |

## Changes in ZH-CP-027

- `src/probe.c`: compile the x86 KVM smoke payload only on x86-64. Other architectures report `ENOTSUP` and continue to the independent secret-memory probe; no foreign machine code is executed.
- `src/seal.c`: compile x86-64 ptrace/syscall-injection helpers only on x86-64. On other architectures, the arming prerequisites return `ENOTSUP`, so `arcum_seal_arm()` cannot silently omit existing-task blindfolding or foreign BPF-link FD revocation.
- `src/redteam.c`: retain the x86-64 GPR/XMM/syscall scanner only on x86-64. Other architectures build an explicit unsupported stub that returns 77 instead of compiling a partial scanner.
- `tests/run-tests.sh`: match the expanded T-092/T-093/T-094 output and treat the x86-only KVM smoke as skipped on AArch64, while requiring the existing x86 smoke on x86-64.

## Verification

- `make -C zero-core all` — PASS on AArch64 (full target set built).
- `make -C zero-core test-portable` — PASS on AArch64.
- Strict `-Werror` compilation of `src/probe.c`, `src/seal.c`, and `src/redteam.c` — PASS on AArch64.
- Zero-process lifecycle native suite — PASS, 12 scenarios.
- Zero-process lifecycle ASan/UBSan suite — PASS, 12 scenarios.
- Zero-process lifecycle GCC `-fanalyzer` build/run — PASS, 12 scenarios.
- `make -C zero-core test` — NOT PASS on this host. As an unprivileged run, the BPF self-check cannot access BPF (`EPERM`). As root, the suite passed through the platform gate but stopped at the core-dump negative/positive control: the host routes core dumps to Apport (`/usr/share/apport/apport`), and the expected anonymous-memory core control was inconclusive. This is recorded as an environment/test limitation, not a pass.
- The disposable exact-kernel task-storage/QEMU probe evidence remains as previously recorded; this pass did not attach production BPF hooks or arm Zero on the host.

## Release/security boundary

AArch64 compilation and portable tests are not AArch64 Zero security qualification. Before AArch64 can be called supported for protected execution, implement and test native AArch64 task-stop/register access and syscall injection (or replace the mechanism with a safer architecture-neutral kernel interface), native seccomp syscall/architecture policy, BPF link FD revocation, and a native ARM KVM guest probe. Then run full privileged regression and disposable guest adversarial qualification. Until then AArch64 must remain unarmed and fail closed.

No architecture should be advertised as host-confidential based only on build/test results. ZH-015 and ADR-0001 remain PARTIAL/PROPOSED respectively.
