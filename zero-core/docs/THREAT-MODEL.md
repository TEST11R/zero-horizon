# Threat model

## T-076–T-078: owner private-key parsing and destructive key regeneration

Before T-076, the owner keyfile parser could accept valid lowerhex followed by hidden trailing content and retain copies of the private ASCII key in unzeroized heap memory. A new bounded canonical parser performs read/open on regular single-link, final-no-follow files, requires private owner/mode and scrubs stack temporaries. Its test initially exposed that a failed open left the caller output unchanged; this was corrected and verified. This reduces accidental memory residue and malformed-file ambiguity, but it does not prevent privileged control of the owner machine itself.

T-077 fixes a high-impact availability/data-loss risk: owner keygen previously used `O_TRUNC` and could irreversibly replace old signing or X25519 decryption keys when run in an existing key directory. The new writer and four-name preflight refuse reuse, use O_EXCL for the actual write, and fsync file+directory. Exact-source tests passed under ASan/UBSan with injected sync failures. Back up owners' private keys safely; existing volume data remains unrecoverable if its only matching X25519 private key is lost.

T-078 fixes the general file-reader bound. The old 4096-byte initial allocation could read more than `max` and accept oversize input, or reject an exactly-max file. The new source uses max+1 overflow detection and source-equivalent local negative tests passed. The full linked owner/broker and sealed Debian guest tests remain outstanding. None of these hygiene changes establish an outer-host-root security guarantee or volume anti-rollback.

## T-075: simulated remote transport is not host-provider protection

The owner-remote-object launcher keeps the Ed25519 signing key and plaintext local, opens a temporary SSH Unix-stream forward, and invokes the existing pinned identity owner client. It refuses unsafe host option injection, malformed pre-enrolled pin, insecure private-key permissions and existing output paths. Exact script and local Python Unix socket/SSH/owner stub simulation passed. This verifies **argument placement and local key custody only**. It does not prove the remote broker is genuine unless its application-level pinned handshake succeeds in a real live run; nor does it prevent an outer KVM provider reading guest RAM. Independent trusted enrollment and guest root BPF-link tamper controls are still open.

## T-073: pre-existing ptrace denial is not Arcum proof

Yama/AppArmor/capability or another LSM can block root PTRACE_ATTACH even without the Arcum seal. The T-072 disposable BPF detachment test now demands an actual successful pre-seal root attach/detach of its own test child; failure produces `BLOCKED_PREEXISTING_PTRACE_DENIAL`. The linked evaluator classifies `EXPOSED_ROOT_DETACHED_PTRACE_LSM` and removal under a different surviving ptrace barrier as security failures, while missing capabilities or ambiguous BPF syscalls remain BLOCKED. Local strict C compile and Python classifier regressions passed; no real guest detachment has run.

## T-074: owner-side GET filename durability and output authenticity limits

A file `fsync()` alone does not guarantee a newly created directory entry survives a crash. The owner GET output writer now fsyncs the containing directory after the newly created private `0600` file has been fully written, fsynced, and closed. It will not overwrite existing files or follow symlinks, and injected file/directory `fsync` errors refuse success. Both exact production-module regressions passed under ASan/UBSan as root and UID 65534. This local owner file handling does not hide plaintext from a compromised owner machine or prove durability on all filesystems. The signed guest roundtrip remains NOT RUN.

## T-071: signed object GET does not prove host-root confidentiality

T-070 showed a signed UNLOCK to KEY_HELD with AppArmor enforce and denied guest-root ptrace. It did not show that the in-memory DEK was safe *during* an authenticated GET or that a different external host could not trace the outer QEMU process. T-071 adds bounded owner `auth-put`/`auth-get` commands, a binary GET roundtrip and wrong-pin negative control in the disposable guest. A passing future T-071 run would establish functional signed object RPC and the same in-guest root controls, **not** in-flight outer-host secrecy. Portable C and verifier tests passed locally; the full guest has NOT RUN after these changes.

## T-072: root can target BPF attachment independent of frozen map state

The production seal depends on live BPF LSM ptrace/task_kill links. `BPF_F_RDONLY_PROG` and `BPF_MAP_FREEZE` defend map mutation, NOT the independent kernel commands `BPF_LINK_GET_FD_BY_ID` and `BPF_LINK_DETACH` (documented at https://docs.kernel.org/userspace-api/ebpf/syscall.html). Privileged root may try to open a link by its kernel-assigned ID, detach it, and regain ptrace access. T-072's deliberately isolated PID-1 experiment tests only its OWN test link; it never targets a live broker. The presence of this API does not by itself prove the attack will succeed on the tested kernel, so do not label exposure until a real guest result is captured. The code compiled and its non-guest guard passed; the actual destructive attack remains NOT RUN. Ordinary nested QEMU guests also do not hide memory from the outer provider-host kernel.

## Short positive send is not a complete lab response (T-069)

A single Unix SOCK_STREAM `send()` can return fewer bytes than requested. The old unauthenticated lab broker path accepted any nonnegative count as success, potentially truncating large plaintext-hex GET results. T-069 sends until complete or fails on zero/error, while preserving the already-correct authenticated production framing. Exact unit tests passed ASan/UBSan; no live large-payload broker test ran. No confidentiality improvement is claimed for plaintext lab traffic or post-arm host root.

## GET ordinary-memory residual and stack-pressure threats (T-067)

A former 700-KB response stack array existed on every broker request. On GET, data was hex-encoded into heap memory and copied again to that stack buffer, unnecessarily creating two plaintext-hex copies. The broker now uses one bounded heap reply and wipes it after its send attempt, with only a small stack buffer for ordinary replies. The exact portable GET encoder test passed under ASan/UBSan; the complete broker and adversarial memory inspection have not run with this revision. Plaintext remains observable during authorized processing if host root escapes the outward isolation boundary.

## Encrypted volume durability ordering and incomplete transaction risk (T-068)

The old `write_full` could spin indefinitely on a zero-progress write, and `volume_put` lacked a separate durability barrier between appending object ciphertext and publishing its encrypted index. Zero writes now fail, and a pre-index `fsync(fd)` is required before header/index update; the final fsync is retained.

**Residual:** the index/header is still overwritten in place. A crash during the 4096-byte header update can corrupt the authenticated index. Neither ordered fsync nor AES-GCM makes the transaction atomic or blocks replay of previously valid ciphertext. Crash-safe copy-on-write generations plus independent owner-held freshness are still needed. Standalone source-equivalent write-loop tests passed, not a full crash or root-host test.

## Local replay journal is not an independent freshness anchor (T-065)

The old nonce journal code treated unreadable files as missing, tolerated invalid suffixes and did not verify full writes/durability. A malformed file could therefore suppress local replay detection or lose recently added records after an interruption. The new strict module rejects every parse/read/open error other than ENOENT on missing initial journal, verifies private regular single-link inode, limits length, and checks file plus first-creation directory fsync. Its exact source and two regression tests passed as root and unprivileged UID 65534 under ASan/UBSan, including injected EIO from fsync.

**Fundamental limitation:** host root can still remove or restore a previous valid on-disk nonce journal. Even crash-durable local records and AES-GCM do not prevent valid ciphertext snapshot rollback. Independent owner-held freshness commitments or an equally trusted off-host record remain a software-only research requirement; no anti-rollback protection is claimed from the journal.

## Protocol-level malformed oversized GET error (T-066)

The authenticated GET overflow reply previously contained a literal backslash and the character `n`, not a line-feed delimiter. T-066 centralizes a byte-exact LF-terminated error in `src/rpc_budget.c` and tests it under ASan/UBSan. This is parser/protocol correctness only, not host-root isolation.

## Host-root custody versus authenticated remote owner (T-063)

A successful signed handshake proves that some party possesses the owner signing key. It does not prove the signing key is outside the malicious host. In Builder 2 T-059, root of the same QEMU guest could read `/owner/ed25519.priv` and `/owner/x25519.priv`; therefore that exercise was not a root-resistant ownership boundary. T-063 introduces a *separate owner-machine launcher* that supplies the existing auth-unlock client through an SSH Unix-socket forward while keeping all private keys and the 4096-byte trusted wrapped-DEK volume header local. The broker pin and expected measurement are read from owner-side files enrolled **before** hostile root. An attacker can replace/proxy the remote socket but cannot impersonate a pinned Ed25519 broker without its signing key, assuming the signing key and software enforcement are intact. SSH host keys and encrypted tunnels alone are not Arcum's broker trust root. No real remote KVM/VPS unlock has been run.

A hostile host can still replay a formerly valid ciphertext volume, replace an in-scope kernel policy, detach BPF links if permitted, inspect guest RAM of a nonconfidential nested VM, or deny service. The owner-side pin must be renewed after a broker identity restart through an independently trusted setup. This code does not claim those properties are solved.

## Authenticated frame and GET/PUT size ambiguity (T-064)

The server previously combined a 256-KiB AEAD frame transport with an 8-KiB command stack buffer, rejecting larger otherwise authenticated requests. GET replies hex-encode data, so an object of 256 KiB cannot fit in a single encrypted text reply. T-064 allocates/wipes a frame-sized command buffer and makes oversized GET replies explicit errors. Exact single-frame GET limit: 131,068 object bytes; for text PUT: 131,065 bytes with one-byte name or 131,034 with a 63-byte name. Pure bound checks passed local GCC/UBSan; the actual broker binary and adversarial large-object exchange are NOT RUN. Binary/chunked object RPC remains an open security and functional boundary.

## Production owner response semantics and signed-reply confusion (T-060)

An authenticated AEAD record does not automatically make a response a successful operation. The T-059 owner CLI accepted any `UNLOCK` reply beginning with two bytes `OK` and parsed `SESSION` via substring/sscanf. T-060 introduces exact, length-delimited grammar and requires the precise `KEY_HELD` success receipt, rejecting misleading `OKAY`, embedded NULs, surplus fields and wrong expected measurements. The exact two new source files passed an isolated GCC/UBSan regression, not the full production broker-owner flow.

T-061 wipes the decrypted production request buffer and used plaintext GET response after each operation. This reduces *residual lifetime*, but cannot stop hostile-root inspection during operation if outward BPF/AppArmor protection fails.

T-062 demands exact AppArmor profile identity and literal enforce mode from the counted kernel procattr readback; prefix-compatible names and hidden-NUL suffixes fail. A standalone pure-parser regression passed, but a live enforcing production profile was NOT re-tested. The guest from T-059 remains QEMU without a Firecracker jail and used an owner private key stored in that guest.

## Authenticated-fixture downgrade and semantic-response threats

Even a signed handshake is unsafe if the same socket silently falls back to plaintext commands. T-052 closed that fallback in the test-only broker fixture: nonbinary legacy commands cannot reach the lab legacy handler when `--auth-test` is active; three-second receive/send timeouts bound incomplete socket handshakes. The actual broker executable regression remains **NOT RUN**.

An encrypted, authenticated `OK` reply may still describe an unexpected operation or stale measurement. T-053 added an exact response-schema and expected-measurement check to the owner `auth-status` client, plus bounded socket I/O. The exact GitHub owner client and repository test source files were compiled with existing OpenSSL EVP shims; a correct response passed, while forged pin, wrong expected measurement, malformed authenticated response and wrong authenticated response measurement were rejected. **No live protected production broker was tested.**

## Mutable encrypted index zero-length bypass and snapshot rollback

T-057 found a source-level authentication bypass: `decrypt_index()` treated untrusted `index_ct_len==0` as a valid empty index without verifying AES-GCM. Since `volume_create()` always encrypts an 8-byte empty index, zero is never a legitimate on-disk value. The code now returns `AR_INTEGRITY` for index length under 8 or above `ARCUM_INDEX_MAX`, and requires the authenticated count to match the entire index length exactly.

The local source-equivalent OpenSSL unit test passes normal empty-index validation and rejects zero/short/oversize length and wrong GCM tag; a full throwaway-volume test with GET/PUT and ciphertext edits is committed but not yet executed. This closes the identified fail-open parser path in source, **not** the possibility of a complete ciphertext snapshot rollback. A post-arming root with storage write access can replay older *valid* encrypted data until the system checks an independently trusted, fresh owner-held commitment.

## Landlock path rights and additive-policy hazards

The broker's policy rehash needs read access after sandbox installation. It must not gain write access to a whole volume parent directory. T-055 changes this to exact regular file inode grants, read-only for the policy and read/write for the encrypted volume. File aliases or placement inside writable runtime are rejected because additive Landlock rules would defeat those narrower permissions.

T-056 passes ten source-equivalent layout tests, including symlinks, hardlinks and nested paths. Kernel Landlock enforcement is BLOCKED here (ENOSYS), so no PASS is claimed for an actual filesystem sandbox. This is inward confinement only; it does not prevent an external privileged root from removing BPF LSM links.

## Broker identity custody and active relay

T-046 validates ephemeral `memfd_secret` broker signing-key storage and closed FD in one local process; it is not an LSM security seal. T-047 validates pre-arming public-key enrollment simulated with trusted pipes between separately key-generating processes. T-048 exercises an active third-party AF_UNIX relay that modifies an ephemeral key, challenge, or owner signature; all three variations fail handshake. A root attacker arriving **before** that public-key enrollment can substitute pins, and a root attacker arriving **after** can still attack the broker's memory if the outward kernel seal can be detached. Neither condition is solved by these tests.

The production broker remains disabled. Merely generating a private key inside secretmem without verifying the entire root-resistance boundary is insufficient for live DEK release.

## Signed two-process socket handshake evidence

T-045 proves that the stand-alone prototype can perform actual AF_UNIX owner/broker signatures, owner/broker ephemeral key exchange and encrypted key confirmation across a process boundary, and reject wrong identity pins and measurement. It does **not** prove that an authenticated service is bound to the real broker, that signing keys are protected after seal, or that BPF policy cannot be detached by root. An unpinned identity received from hostile root remains an impersonation risk. No production key should be released until all of these are addressed.

## Owner–broker cryptographic protocol prototype (isolated)

A production-ready owner channel must authenticate both parties against independently pinned Ed25519 identities, bind both X25519 ephemeral keys, expected measurement and fresh owner challenge, and encrypt every request AND response. T-038–T-041 exercise those cryptographic properties in standalone code; they do not test real IPC. The production legacy RPC dispatcher is now a **default-deny** path, rather than a blacklist of only GET/PUT/UNLOCK (T-042). The new cryptographic modules are not yet connected to that dispatcher and the readiness gate is deliberately false.

In-scope root may replay old public proofs or substitute unauthenticated socket responses; signature and transcript checks reject the tested variants but no live protocol resumption or restart binding has been verified. Counter state must never restart with identical AEAD keys; forced shutdown and clean restart must generate fresh session ephemerals.

## Newly confirmed protocol threat — unauthorized local broker commands

Host root can connect to a mode-`0600` AF_UNIX broker socket. The v1 `GET` and `PUT` handlers did not authenticate the caller after signed unlock; the owner may authenticate its *unlock authorization* but did not authenticate the broker's SESSION identity. Substituting a fake ephemeral session key and copying an expected measurement can undermine key release. T-035 explicitly tests the production deny policy, not a complete authenticated channel.

The engineering branch now denies **every** production legacy RPC command and refuses `arm` / `daemon` in production until an authenticated owner channel is implemented. That means there is no working production key release in this branch. Lab crypto and earlier historical production-guest tests remain useful but are not security evidence for production readiness.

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
| AppArmor tracee ptrace, BPF LSM, Landlock | Not enforceable on this host (`production_capable=false`, BPF LSM probe `ENOENT`). On a Debian 6.1 cloud guest, `arm --profile production` exited 0 and the broker reached `KEY_HELD` with `seal=sealed`. Root `PTRACE_ATTACH`, `process_vm_readv`, and `SIGKILL` returned `EPERM` (T-025). Landlock restricted the broker's filesystem. AppArmor's directory was present; a profile load was not recorded. The broker was not inside Firecracker. |

## Root controls over BPF link attachment

`BPF_LINK_GET_FD_BY_ID` allows discovery of links by kernel ID subject to permission checks. `BPF_LINK_DETACH` can remove an eligible link. These capabilities are separate from BPF map permissions, so `BPF_MAP_FREEZE` and `BPF_F_RDONLY_PROG` do not establish that attached LSM hooks remain active. T-033 prepares an owned-link test and reports that the sandbox itself denies link-ID access (`EPERM`). The controlled Debian/Ubuntu guest detachment experiment is NOT RUN.

**Production requirement:** An arm that releases keys must demonstrate the entire root adversarial baseline on that kernel, including BPF policy and link control; merely passing the gate or seeing `seal=sealed` cannot prove long-lived link integrity.

## Policy-map tampering after arming (new experiments)

On the ChatGPT sandbox kernel 6.18.57, T-028 confirmed `BPF_MAP_FREEZE` blocks `BPF_MAP_UPDATE_ELEM` syscall writes for array and hash maps. T-029 confirmed **the frozen map could still be altered from a newly loaded BPF program**. Therefore map freezing alone fails the host-root threat model if that root can load BPF. T-030 confirmed `BPF_F_RDONLY_PROG` rejects mutating BPF programs on both map types, and freezing then rejects userspace updates. T-031 confirmed a readonly BPF program can still read the frozen map. All results use disposable maps. The production LSM code has been changed but was NOT RUN against an armed broker in this sandbox.

**Still unresolved:** A sufficiently privileged attacker may detach an LSM BPF link, interfere with pinning, or alter the policy manager. No seal-irreversibility or full VPS production claim follows from these map tests.

## Fail-closed rules implemented

Integrity failures halt: bad owner signature, volume authentication-tag failure, executable path hash change, policy hash change, stable header change. The process zeroes the secret page, writes `state=HALTED`, and exits. A refused production arm never reaches `KEY_HELD`.
