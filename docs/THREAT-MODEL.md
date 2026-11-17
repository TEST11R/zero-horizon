# Threat model

## In scope

A person who becomes root on this kernel after arming, who does not have the owner's private keys, and who does not have a kernel exploit. They may use ptrace, `/proc`, `process_vm_readv`, signals, ordinary file reads, and the kernel's existing device nodes.

## Out of scope, stated so they are not implied

- Kernel exploit, malicious module, or arbitrary kernel memory read if `/proc/kcore` or `/dev/mem` is actually openable.
- The hypervisor, the VPS provider, disk snapshots, and the serial console.
- Compromise before arming. The owner key and the first boot are trusted.
- Denial of service. Root can still signal and, on this kernel, can `SIGKILL`. Starve/freeze is not defeated.
- Hardware confidential computing. Not used and not required.

## Object map

See `docs/OBJECTS.md`. Every persistent secret is ciphertext. The only plaintext DEK the broker keeps is inside a `memfd_secret` mapping. Plaintext object bytes exist in the client that called `GET`, which is outside the broker, and in broker scratch buffers only for the duration of the request. Those buffers are cleansed before the request returns. The red-team scan after `GET` did not find the marker or the DEK in readable broker mappings.

## Residuals proven on this kernel

| Vector | Result |
| --- | --- |
| Read anonymous memory via `/proc/pid/mem`, `process_vm_readv`, `PTRACE_PEEKDATA` | Attacker succeeds. Ordinary RAM is not a boundary. |
| Same three reads against `memfd_secret` | Attacker fails (`EIO` / `EFAULT` / `EIO`). |
| `pidfd_getfd` + `mmap` while the secret fd is open | Attacker reads the canary. The broker closes the fd. After close, `pidfd_getfd` returns `EBADF`. |
| `map_files` open of the secret range | `EPERM` in this environment. |
| `PTRACE_POKEDATA`, `process_vm_writev`, `/proc/pid/mem` write | Failed (`EIO` / `EFAULT` / `EIO`). Secret byte unchanged. |
| Core dump, process dumpable | Secret canary present, including with `MADV_DONTDUMP`. |
| Core dump, `PR_SET_DUMPABLE=0` | No core file. Broker denies later `prctl`. |
| `PTRACE_ATTACH` + `PTRACE_GETREGS` on the broker | Attacker succeeds unless the optional watcher is alive. The watcher loses if it is stopped first. |
| Single-step during `GET` | T-017, portable C state on the stack: a 16-byte half was on the stack. T-020, AES-NI asm with a per-step XMM and stack-window sample: `trace_dek_site=xmm` at step 293813 of 675620. Stack and heap were not reported. Readable maps after the call still did not contain the DEK. A tracer who single-steps still takes the half from XMM. |
| Redirected `syscall` instruction | `prctl` still returns `-EPERM`. `openat` + `write` of the secret page returns 32 bytes that match the DEK (T-021). The broker stays in `KEY_HELD` after registers are restored. Seccomp cannot tell this RIP from glibc's. |
| `kill(pid, 0)` and `SIGTERM` | Signal is permitted. `SIGTERM` runs the wipe path. `SIGKILL` is not handled. |
| KVM guest using secret pages as RAM | `KVM_RUN` returns `EFAULT`. Not a usable hiding place for guest RAM. |
| Open `/dev/mem` and `/proc/kcore` as uid 0 | `EPERM` in this environment. Do not generalize. A stock VPS kernel with `CONFIG_DEVMEM` may differ. This kernel's config has `CONFIG_DEVMEM=y` and `CONFIG_STRICT_DEVMEM=y`; the open was still refused, consistent with a container policy rather than a kernel guarantee. |
| AppArmor tracee ptrace, BPF LSM, Landlock | Not enforceable on this host. Production profile refuses to arm. T-022 checks the fixed walker and a socket-filter twin of the sealed flag (`run=3/7/3`). The LSM load here still returns `EPERM`. On a Debian 6.1 cloud guest the same program attached: protected `PTRACE_ATTACH` returned `EPERM`, an unprotected pid stayed attachable, and `kill(2)` including `SIGKILL` returned `EPERM` while the target kept running (T-023). That guest had no secretmem and no broker. Landlock and AppArmor were listed, not exercised. |

## Fail-closed rules implemented

Integrity failures halt: bad owner signature, volume authentication-tag failure, executable path hash change, policy hash change, stable header change. The process zeroes the secret page, writes `state=HALTED`, and exits. A refused production arm never reaches `KEY_HELD`.
