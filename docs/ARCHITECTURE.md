# Architecture

Arcum Zero is a same-kernel execution boundary. After arming, a live root user on this kernel — without a kernel exploit and without the owner's key — should be unable to read protected objects. The boundary is software only. It does not survive a compromised kernel, the VPS hypervisor, snapshots, or console access.

## T-076–T-078: canonical key parser, non-destructive keygen, exact read limits

The owner process no longer reads its Ed25519/X25519 private keys through the generic heap-backed `arcum_read_file()` followed by a second unwiped heap copy. `src/owner_keyfile.c` parses exactly 64 lowercase hex chars with optional LF from a bounded, zeroized stack buffer. It refuses hidden suffix, NUL, malformed hex, symlink/hardlink and permissive private-key mode; every error path zeroes caller output. The first source test detected an uncleared output on symlink-open denial; this was fixed and exact-source GCC ASan/UBSan tests passed as root and UID 65534.

Key generation now uses a create-only writer in the same module. All four identity paths are preflight checked, and actual `O_CREAT|O_EXCL` ensures old keys are never replaced. New files use private mode, complete write, fsync file and parent directory. Exact-source no-clobber, symlink and injected fsync failure tests passed with strict GCC ASan/UBSan as root and unprivileged user. A partial failure may leave newly created identity files; it must not truncate a previously existing key.

The generic `arcum_read_file()` was found to accept files larger than caller max if max was under 4096, and reject some exactly-max files. It now uses a bounded max+1 probe and a clean fail-closed API. The exact committed C regression passed locally against source-equivalent extracted revised reader with GCC ASan/UBSan, but the complete `util.c` linked target and real authenticated upload remain NOT RUN.

## T-075: remote owner object transport keeps keys local

An owner-controlled machine can now invoke `scripts/owner-remote-object.sh` for `auth-put`/`auth-get` through an SSH local Unix-socket forward. The launcher validates a local pre-enrolled broker pin, expected measurement, private owner Ed25519 key mode, mode-specific local input/output paths and SSH destination, and refuses invalid inputs before creating the forward. The existing owner CLI then performs its independently pinned signed/AEAD handshake and object request. SSH argv carries only the broker host/socket, not the keys or plaintext object paths. Source/test Git blobs were verified and Bash/AF_UNIX stub simulation passed. Real external-VPS signed GET/PUT and owner-key custody remain untested on a production guest.

## T-073–T-074: reliable verification and a directly tested output module

T-073 adds a *pre-seal* PTRACE_ATTACH/PTRACE_DETACH control to the disposable root BPF link-detachment experiment, avoiding false attribution to Arcum when Yama or another LSM already denies tracing. The new `verify-link-t073.py` evaluator never reports a root-resistant PASS simply because detachment returned an error. Link removal is an Arcum failure even if another policy still blocks ptrace; missing capability/no evidence is BLOCKED. Its exact Python source/test passed, and the exact test C compiled with strict warnings. No actual guest link detachment ran. `verify-guest-t071.py` was also hardened to reject exit 127, signal exits and Boolean stand-ins as successful wrong-pin refusals.

T-074 extracts owner-local GET output creation into `src/owner_file.c`, linked into `arcum-owner` and directly into two portable tests (not a source-equivalent helper). Files are private `0600`, new-only, refuse symlinks and existing paths, and return success only after both file and containing-directory fsync complete. Exact-module GCC ASan/UBSan tests passed as root and unprivileged UID 65534; the second test injects errors into each fsync and checks fail-closed cleanup. Complete signed CLI/guest still NOT RUN. More details: `tryouts/2026-11-18/link-t073-and-owner-output-t074-evidence.log`.

## T-071–T-072: owner object operations and disposable root link adversary

An owner can now issue `auth-put` and `auth-get` over the same pinned Ed25519/X25519 authenticated channel family used by T-070. These operations occur after a previously successful signed UNLOCK and don't export the broker's DEK. A strict owner-side object parser validates the counted `OK pt=<lowercase hex>\\n` response; PUT succeeds only with exactly `OK\\n`. The client refuses to overwrite an existing file or follow a symlink, and immediately wipes temporary plaintext buffers. Portable parser and source-equivalent output file helper regressions passed on exact test sources; complete CLI and sealed guest execution remain untested here.

The Debian PID-1 guest harness has been extended to verify sealed KEY_HELD before attempting a binary PUT and GET, byte equality, mode 0600, and wrong-pin GET rejection. It prints a new `OBJECT_RESULT` record alongside T-070's original `RESULT`; `scripts/verify-guest-t071.py` fails closed if either record is missing or any required security flag/operation fails. Only the verifier's synthetic fixtures passed locally. There is no new real guest result.

For the highest-risk outward boundary, T-072 adds a *separate destructive test binary* that creates and freezes its own BPF LSM links, then attempts to obtain the test ptrace link fd by ID and detach it using the kernel interface. It may run ONLY as PID 1 of a deliberately boot-tagged disposable QEMU guest. It never enumerates or alters a production link. Local strict syntax and non-PID-1 refusal passed; the kernel detachment experiment is NOT RUN. Kernel documentation explicitly supports get-link-fd-by-id and forceful detach; map freeze is a separate control and cannot by itself prove link immutability.

## T-069 — Complete lab Unix stream replies

Signed production responses already use `arcum_channel_socket_send()`, which retries short writes and EINTR. The legacy lab response path formerly called `send()` once, incorrectly treating any nonnegative short write as a complete reply. Large plaintext lab GET responses could therefore truncate. `src/stream_io.c` now sends all bytes with `MSG_NOSIGNAL`, retrying EINTR and positive short writes, and failing on zero progress or errors. Only the lab/plaintext branch uses this new helper; production signed framing remains unchanged. The exact committed helper and `tests/stream-send-test.c` passed GCC ASan/UBSan with injected send failures; the full broker has NOT RUN. This is a lab transport fix, not permission to use unauthenticated production RPC.

## T-067–T-068: bounded GET reply and ordered encrypted-volume writes

T-067 removes the broker's unconditional `char resp[700000]` stack allocation. Ordinary status/error replies fit a small 512-byte stack buffer; object GET now calls the pure `arcum_rpc_encode_get_reply()` from `src/rpc_reply.c`, which creates exactly one bounded `"OK pt=<hex>\\n"` heap response. The decrypted object buffer is wiped before sending; the encoded response is wiped after the send attempt, even if the transport fails. Lab still supports the existing full 256-KiB object format, while authenticated one-frame GET retains T-064's smaller explicit bound. Exact committed encoder and test sources passed standalone GCC ASan/UBSan, T-067. The complete broker with this change has NOT RUN.

T-068 fixes zero-progress `write()` handling in `src/volume.c` (zero now fails rather than spinning), and makes `volume_put()` require `fsync()` of appended encrypted object bytes **before** updating the authenticated index in its 4096-byte header. The existing final fsync remains after the header write. This reduces possible reordering of ciphertext versus index on crash, but the header update remains IN PLACE, not crash-atomic. The exact new test source compiled with a source-equivalent corrected `write_full()` and passed ASan/UBSan checks for zero, EIO, EINTR, partial and empty writes. Full linked volume/fsync integration and crash tests remain NOT RUN. Software-only trusted remote freshness remains unsolved.

## T-065–T-066: fail-closed nonce journal and canonical overflow error

The broker's production UNLOCK nonce history is now handled by an isolated portable C module, `src/nonce_journal.c`. The previous `fopen` loop treated *any* read-open error as an unused nonce and did not reject damaged journal records. Previous append accepted a short `write` and did not validate persistence. The new journal demands one exact 65-byte lowercase-hex-plus-LF record per nonce, private single-link regular file owned by the broker, and a complete single append. It rejects malformed/partial records even if an earlier entry matches, all non-ENOENT open errors, symlinks, hardlinks, wrong file mode/owner and files above 8 MiB. A newly created journal is fsynced along with its parent directory; each subsequent append is fsynced and all errors return failure before KEY_HELD acknowledgment. The broker remains the sole serialized writer.

The actual `src/nonce_journal.c` and both committed regression sources, verified against their GitHub blob hashes, passed GCC 14.2.0 with `-Werror -Wpedantic -fsanitize=address,undefined` as root and as UID 65534. A separate GNU linker `--wrap=fsync` test deliberately injected file and directory sync failures and observed refusal. **The complete repo-linked production broker and an actual durable reboot/guest power-failure scenario have NOT RUN after the change**. A privileged host root can still delete or replay its journal or roll back an encrypted volume. This is local crash/error handling, not trusted monotonic state.

T-066 also moved the authenticated oversized-GET error string into `src/rpc_budget.c` so the broker sends exact `ERR response-too-large\n` including a real LF byte instead of the earlier literal backslash+n. A byte-exact pure regression passed under GCC ASan/UBSan; no complete production socket response test has run.

## T-063–T-064: external owner process and bounded production object transport

A signed owner channel cannot protect against host root if the harness stores `/owner/ed25519.priv` and `/owner/x25519.priv` on the broker VPS. In T-059 those files intentionally lived inside the QEMU test guest. The new `scripts/owner-remote-unlock.sh` supports a separate owner machine holding its private Ed25519/X25519 files, a local trusted 4096-byte volume header, and a previously pinned broker public identity/measurement. It uses OpenSSH Unix-stream local forwarding solely as transport, and executes `arcum-owner auth-unlock` **locally**, without uploading owner private keys. This is a **software-only trust-inversion building block**, not a verified remote production deployment or trusted key-enrollment protocol.

The launcher refuses malformed pins, missing local keys, truncated headers, unsafe SSH host arguments and unavailable local forwarding. Its exact GitHub blob and exact regression harness passed a Python Unix-socket-based SSH simulator test locally (T-063). Real SSH, remote broker, out-of-band first enrollment and compromised-host adversarial behavior remain NOT RUN. A broker identity regenerated on restart requires new trusted enrollment; SSH host key verification is not a replacement for Arcum's broker pin.

Separately, T-064 corrects a mismatch between the channel's 256-KiB authenticated frame limit and `serve_production()`'s former 8-KiB fixed command buffer. The broker now uses a bounded, wiped request allocation, permitting a full-size authenticated frame. Its text `GET` response hex-expands object bytes; replies over 131,068 object bytes are explicitly rejected as `ERR response-too-large` to avoid silent frame failures. `src/rpc_budget.c` expresses pure GET/PUT single-frame budgets; the exact source and regression test both passed local GCC/UBSan boundary tests. There is no claim that text GET/PUT can carry the full 256-KiB volume object size; implementing binary/chunked application frames is still needed.

## T-060–T-062: strict owner receipts, prompt plaintext cleanup, exact AppArmor label

Builder 2's T-059 integrated the authenticated Ed25519/X25519 owner channel into the *production* broker and demonstrated `KEY_HELD` in a Debian 6.1 QEMU guest. T-060 hardens the consuming owner: `arcum-owner auth-unlock` now accepts exactly `OK pub=<64 lowercase hex> measurement=<expected 64 lowercase hex>\\n` as a SESSION reply, then only `OK state=KEY_HELD\\n` as a successful UNLOCK receipt. It rejects arbitrary encrypted `OK` prefixes, malformed/duplicated fields, hidden NULs, mismatched measurement and trailing bytes. The pretrusted expected measurement is used in the signed authorization. New `src/owner_reply.c` and `tests/owner-reply-test.c` passed GCC/UBSan locally as exact committed source files. The full owner executable has NOT been run with this revision.

T-061 reduces ordinary stack plaintext residuals: `serve_production` wipes its decrypted `cmd[8192]` on all receive/dispatch paths; after an encrypted GET reply is sent, the used hex plaintext response is immediately wiped from `handle()`'s stack buffer. This does not stop tracing plaintext during an operation or prove root cannot disable an LSM link. Actual protected broker execution remains NOT RUN after this change.

T-062 changes AppArmor's enforcing-profile readback from loose prefix and substring checks to **exact byte-counted** identity and mode validation. The verifier allows one optional terminal NUL (observed in this sandbox's procattr readback) but rejects an embedded NUL with further data. Source-equivalent pure parser cases passed under GCC/UBSan. This does not demonstrate that `arcum-broker` was loaded or confined on the local host.

The branch is intentionally separate from Builder 2's `df01d2e` commit; no hardware prerequisite is introduced, and no unverified T-059 guest result is promoted to a stock-host security claim.

## Trust inversion

The host root is the adversary after arming. Controls that only constrain the guest (namespaces, seccomp, jailer) are inward. They stop the workload from attacking the host. They do not stop the host from reading the workload. Confidentiality therefore cannot depend on them.

What can still work without confidential-computing hardware:

1. **Ciphertext at rest.** The volume file is AES-256-GCM. Root reading the file sees ciphertext and a wrapped data key.
2. **Key release bound to a measurement.** The owner signs `measurement || nonce || session wrap`. The broker verifies the pinned Ed25519 key before it unwraps the DEK into `memfd_secret`. A bad signature zeroes state and halts.
3. **Secret pages for the DEK.** On this kernel, `memfd_secret` pages are not returned by `/proc/pid/mem`, `process_vm_readv`, or `PTRACE_PEEKDATA`. The mapping is still visible as `/secretmem`. The fd must be closed after `mmap`. While it is open, `pidfd_getfd` plus `mmap` returns the bytes (T-014).
4. **A seal that denies ptrace itself.** On this host, register state is still visible: `PTRACE_ATTACH` and `PTRACE_GETREGS` succeed. A tracer who points RIP at a `syscall` instruction can `write` the secret page to a file the broker opens; seccomp still returns `-EPERM` for `prctl` on that path, and it does not stop `write` (T-021). Only an LSM can make attach fail. This kernel has none: `CONFIG_SECURITY` is not set, and `/proc/sys/kernel/yama` does not exist. `src/seal.c` is the loader. Its BTF walker and jump targets were checked with a socket-filter stand-in (T-022). On a Debian 6.1.0-50-cloud guest the loader attached (T-023). With `secretmem.enable=1`, a sealed holder was unreadable (T-024). The same kernel then ran `arcum-broker arm --profile production` (exit 0) and unlock reached `KEY_HELD`; root `PTRACE_ATTACH`, `process_vm_readv`, and `SIGKILL` returned `EPERM` (T-025). That guest is not this host, Firecracker was on `PATH` but not started, and its RAM is ordinary memory of the QEMU process. An optional watcher `SIGKILL`s the broker if `TracerPid` becomes non-zero. Root who stops the watcher first still attaches (T-018). Production arming on this host still refuses to start.

## Components

| Piece | Role |
| --- | --- |
| `arcum-gate` | Live probe. Writes JSON. Never claims a capability it did not just exercise. |
| `arcum-broker` | Daemon. Holds the DEK only in secret memory. Serves one volume. |
| `arcum-owner` | Offline owner. Ed25519 authorization and X25519 unwrap. Private keys stay in the owner directory. |
| `arcum-redteam` | Root-side reads against a live broker. |
| `scripts/launch-firecracker.sh` | Fail-closed jailer launch. Refuses to start without a measured kernel and rootfs. |
| `enforcement/apparmor`, `enforcement/bpf` | Profiles for kernels that actually have those LSMs. Not loaded here. |

## Arming profiles

`lab` starts the broker on an incomplete kernel, stamps `claim=lab-only-not-a-sealed-environment`, and still enforces cryptography, measurement, and the input self-check. It is for tests. It is not a sealed environment.

`production` calls the same probe and exits 2 unless KVM, secretmem, BPF LSM, AppArmor, Landlock, BTF, Firecracker, and jailer are all present. It does not create a socket and does not release a key.

## What KVM does and does not do

`/dev/kvm` on this host accepts `KVM_CREATE_VM`, `KVM_CREATE_VCPU`, and `KVM_RUN`. A real-mode guest executed `out dx, al` of the byte `A` to port `0x3f8` (`KVM_EXIT_IO`).

Guest RAM backed by `memfd_secret` is accepted by `KVM_SET_USER_MEMORY_REGION` and then `KVM_RUN` returns `EFAULT`. Secret pages are not GUP-able, and KVM needs to access them. Guest RAM in a Firecracker or custom VMM therefore stays in ordinary mappings, which root can read through `/proc/pid/mem`, until an LSM denies those reads. Shipping a microVM does not hide it from same-kernel root.

## BPF LSM link lifecycle: root-side adversarial test

After sealing, both LSM programs are represented by kernel BPF links held by the broker. Map freezing and `BPF_F_RDONLY_PROG` prevent the tested map-value writes, **not** link detachment. The `BPF_LINK_GET_FD_BY_ID` and `BPF_LINK_DETACH` APIs may let a suitably privileged post-arm root obtain and detach a link without reading the broker's memory. Such a result would invalidate the confidentiality boundary. AppArmor confinement of the broker alone does not necessarily constrain an unconfined host root.

The disposable PID-1 `arcum-seal-try` harness now supports `arcum.link_detach_test=1` in the **guest kernel command line**. It uses `BPF_OBJ_GET_INFO_BY_FD` to identify only its *own ptrace link*, forks a separate uid-0 attacker with inherited BPF file descriptors closed, then attempts `BPF_LINK_GET_FD_BY_ID` and `BPF_LINK_DETACH` against that ID only. It tries ptrace again and prints a separate `LINK-DETACH` evidence line. An attack that regains ptrace is explicitly a security FAIL; a denied detachment is only PARTIAL, since other root-level teardown paths remain untested. No unrelated host links are ever targeted.

The sandbox here has no `/dev/kvm` or BTF and its BPF link-ID operations return `EPERM`. Consequently the capable-guest test is **NOT RUN**. No claim of post-root link irreversibility is made.

## Hardened BPF policy maps (branch experiment, 2026-11-17)

The production LSM loader now creates `sealed` (array) and `pids` (hash) with `BPF_F_RDONLY_PROG`. During `arcum_seal_arm()` it freezes the PID set, sets `sealed=1`, freezes the flag map, verifies the live values and requires that subsequent userspace `BPF_MAP_UPDATE_ELEM` calls return `EPERM`. Missing links/maps or a failed freeze refuse arming before any key release.

**Both controls are required.** `BPF_MAP_FREEZE` alone blocks userspace writes, but a new BPF program can still write a frozen map. T-029 demonstrates this on Linux 6.18.57. The `BPF_F_RDONLY_PROG` creation flag makes that BPF-program write path reject at verification, while syscall initialization is still possible before freezing (T-030). A readonly BPF socket-filter successfully read the flag after freezing (T-031).

These are *disposable-map kernel experiments*, not a successful production broker seal. In particular, `BPF_LINK_DETACH`, pin replacement/removal, and host-root attacks against policy management remain unresolved. Kernel-level compromise and provider/hypervisor inspection remain out of scope.

## Unauthenticated local RPC: production stop condition (2026-11-17)

**Security finding:** In the existing v1 broker, `GET` returns plaintext and `PUT` changes encrypted objects after the broker reaches `KEY_HELD`, without authenticating each local client. The socket's file mode `0600` is not a boundary against the in-scope *post-arming host root*. More seriously, the owner obtains the broker session public key and the measurement over unauthenticated AF_UNIX and signs the resulting unlock transcript. A root-controlled fake endpoint could substitute its own ephemeral key and relay/proxy that signed request; a measurement value alone does not establish which broker owns the private key.

**Implemented production path (T-059):** Plaintext production commands stay denied. The production daemon generates a closed-fd `memfd_secret` Ed25519 identity, and `SESSION`/`UNLOCK` run only after `arcum_handshake_broker`. `arcum_production_owner_channel_ready()` is true for that reason. A Debian 6.1 guest reached `KEY_HELD` with the profile in enforce mode (T-059). That is not a seal of a host whose kernel has no BPF LSM, and it is not an out-of-band pin enrollment. `lab` still speaks the old RPC and is not a sealed profile. Historical T-025 did not exercise this channel.

**Implementation path, software-only:** Provision a broker *identity signing key* and pin its public key to the owner using an authenticated channel **before** the host-root adversary arrives. Keep the broker private key solely in protected runtime memory after arming. Owner sends a fresh challenge and verifies a broker signature over protocol version, expected measurement, session ephemeral public key, challenge and key identifiers. Then derive directional AEAD keys with transcript-bound X25519/HKDF; encrypt and authenticate commands **and responses**, especially `GET` output, and reject replay/counter rollback. Root must not be able to impersonate either endpoint or substitute the encryption keys. A newly generated unsigned identity received after arming is NOT a trust anchor. This does not provide hardware attestation or protect against a compromised kernel or hypervisor.

**Acceptance criteria before enabling production:** fake socket, substituted session key, replay, cross-session reflection, plaintext wire sniff, forged `PUT`, decrypted `GET`, kill/restart and binary substitution tests; full root ptrace/link tamper baseline; independent pinned-key verification and stock supported kernel results. The readiness gate must remain false while any of these are unresolved.

## Software-only owner-authentication prototype — NOT production integrated

The engineering branch now includes three distinct cryptographic building blocks:

1. `src/owner_channel.c`: The broker signs a canonical Ed25519 proof over its pre-pinned identity public key, exact expected measurement, owner-generated challenge and broker X25519 session public key. The owner verifies against an identity key it possessed before the post-arming root adversary arrived; a key supplied on that same socket is not a trust anchor.
2. `src/owner_auth.c`: The owner signs a *separate role-labeled authorization transcript* containing the owner Ed25519 key, pinned broker Ed25519 key, exact expected measurement, owner challenge, **both** X25519 ephemeral public keys. The broker must verify it against the owner's Ed25519 key already stored in the volume stable header.
3. `src/channel_frame.c`: Given an already authenticated transcript and X25519 shared secret, derive two distinct HKDF-SHA256 AES-256-GCM keys (owner→broker and broker→owner). Binary frames are `type(1) | sequence(8) | length(4) | ciphertext | GCM tag(16)`. AAD authenticates the entire header and domain separator. Nonces contain sender role and 64-bit counter. A receiver accepts only the next expected counter; tag failure clears tentative output, and counters advance only on success. Counter exhaustion refuses operation.

**T-038–T-041 tested these algorithms locally** as isolated source-equivalent C builds with OpenSSL EVP shims. The combined simulation signed both directions, checked X25519 shared secrets, exchanged encrypted `GET` and encrypted reply, and rejected substitution/replay. A UBSan AEAD regression and 54 single-byte frame mutations passed. This is NOT a running service. The broker identity is not yet provisioned into protected runtime memory or pinned by the owner in a trusted pre-arm phase, and the broker/owner RPC handlers do not call these modules. No real post-root MITM or kernel protections were validated.

**Life-cycle rules for future integration:** Never reuse channel state or its send counter after a process fork, crash or restart; create fresh owner/broker ephemeral X25519 pairs per connection. Store the broker identity private key and live session keys in protected memory after arming, never as readable persistent plaintext. Require signature verification before key derivation; require owner authorization before decrypting any command; transmit all responses, including errors, encrypted. Wipe all session state on disconnect. A trusted owner channel alone does not stop root from detaching the BPF LSM seal.

The production readiness function stays false until end-to-end wired tests and kernel adversarial experiments pass.

## Wired lab broker/owner status path (T-050–T-051, not production)

`src/broker.c` compiled as `arcum-broker-test` now accepts `--auth-test` **only in lab**. During startup the test daemon creates its own broker Ed25519 identity in closed-FD secretmem, emits a public enrollment pin for an operator to copy *before* the adversarial root phase, and dispatches binary signed handshake messages to a separate authenticated STATUS handler. That handler verifies the owner against the Ed25519 public key pinned in the volume header, measures the daemon locally, and sends an AES-GCM authenticated STATUS reply. It does not decrypt volume objects, perform PUT or release a DEK. The test-only mode now refuses to downgrade to any legacy plaintext command, enforces a three-second socket I/O timeout, and publishes a separate pre-arm test measurement file. The owner enforces a five-second socket I/O timeout and accepts only a precisely formatted authenticated STATUS reply containing the expected measurement. T-053 verified the exact committed owner client and test source files against their Git blob SHAs before compiling with source-equivalent EVP support modules.

The separate `src/owner_auth_client.c`, linked into the real `arcum-owner` CLI as `auth-status`, requires an explicit `--broker-pin` and `--expect` measurement, reads the owner's Ed25519 credentials, verifies the broker's signature, sends encrypted STATUS and checks the authenticated reply. These additions provide an end-to-end **source-level integration path** from the actual owner binary to the actual test broker. `tests/run-tests.sh` includes positive, fake-pin, wrong-measurement, and healthy-retry tests. **The complete repository build and these integrated tests have NOT RUN here** because the private GitHub checkout is unavailable to the sandbox and Actions runners have failed to start; the local isolated C owner client against a forked AF_UNIX listener passed (T-051).

This is a temporary, deliberately nonconfidential lab path. The public pin file and legacy lab measurement cannot establish trust if obtained after hostile root access. In a production design, the identity must be enrolled and pinned before hostile root, the exact same process must then arm BPF/AppArmor/other controls, session state must stay in protected memory, and *every* command/reply including key release and object data must use the authenticated channel. Production readiness remains false.

## Read-only encrypted object GET (T-058)

`volume_get()` previously reused `load_for_update()`, which opened the encrypted volume using `O_RDWR` even for a read-only operation. The storage API now has a shared checked loader and distinct access modes: GET uses `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, while PUT uses `O_RDWR|O_NOFOLLOW|O_CLOEXEC`. This limits the rights of a read operation's file descriptor and permits inspection of encrypted volumes on read-only mounts or under read-only DAC permissions.

The throwaway storage regression checks GET on a mode-0400 file and PUT rejection when run as a non-root user; it explicitly SKIPs this particular DAC assertion under effective UID 0 because root may bypass mode-bit write restrictions. A separate source-equivalent Linux test forked into UID 65534 and confirmed O_RDONLY success, O_RDWR failure and symlink refusal with no UBSan diagnostics. The actual full linked storage test is NOT RUN yet. These permission changes are inward least privilege, not protection against host-root disk access.

## Authenticated encrypted-index integrity (T-057)

A freshly initialized volume always contains an **AES-256-GCM authenticated index**, even when it has zero objects. The plaintext of that empty index is 8 bytes (count=0, reserved=0); the index length stored in the mutable header must therefore never be zero.

Earlier `decrypt_index()` incorrectly returned `AR_OK` and an empty object list when the untrusted index length was zero, skipping its GCM verification. Because the length field is outside the stable volume prefix, a host filesystem actor could zero the field, make GET return NOTFOUND rather than INTEGRITY, and allow a subsequent PUT to replace the index without authenticating the existing one. T-057 replaces this fail-open branch with `AR_INTEGRITY` and also demands a decrypted index of *exactly* `8 + count*REC_SIZE` bytes; no extra authenticated bytes are silently ignored.

The dedicated `make test-volume-integrity` target builds `src/volume.c` and the actual crypto implementation, creates a disposable encrypted volume, mutates length/tag/ciphertext fields and asserts GET and PUT report integrity failures. A source-equivalent authenticated-index unit test using OpenSSL EVP AES-GCM passed on Linux 6.18.57 under UBSan, including a legitimate empty index, zero/undersized/oversized lengths and an invalid tag. The complete repository-linked test, CI and live protected host tests have **not run**.

**Residual:** integrity tags do not prevent a host-root adversary from replaying an older *entire valid* volume snapshot. Software-only rollback resistance requires an independent fresh record controlled by the remote owner or another pretrusted peer; it has not been implemented and is not implied by GCM.

## Object-granular Landlock rules (T-055 to T-056)

Previously, an armed broker could be denied access to its own policy manifest during the per-command integrity rehash. Meanwhile the volume-parent allowance granted unnecessary rights to sibling files.

The new Landlock API takes runtime, encrypted volume and policy paths. It grants READ_FILE on the exact regular policy inode and READ_FILE/WRITE_FILE (plus TRUNCATE on ABI >= 3) on the exact regular encrypted volume inode. Runtime state and socket files retain their existing rights. The volume is modified in place, so an entire writable parent directory is unnecessary.

Landlock grants are additive: a volume or policy inside writable runtime inherits broader rights. The pure arcum_landlock_layout_safe check rejects both overlaps, symlinked files, policy/volume hardlink identity, missing paths, and runtime set to root. This may intentionally reject earlier layouts storing protected files inside runtime.

T-055: the separate-process kernel probe compiled, but this sandbox's Landlock syscall returned ENOSYS (errno 38), so kernel enforcement is BLOCKED. T-056: ten source-equivalent portable layout scenarios passed under GCC UBSan. A real repository-linked build and Landlock-enabled distro kernel run remain outstanding. No production confidentiality assertion follows.

## Pre-arming broker identity custody and enrollment (T-046–T-048)

`src/broker_identity.c` provides an **ephemeral, nonpersistent Ed25519 identity**. Before the root adversary arrives, the process sets `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`, opens `memfd_secret`, maps one page, **immediately closes the descriptor**, generates an Ed25519 seed, copies it into the secret page, wipes the ordinary stack seed and retains only the public key in ordinary memory. Signing reads the private seed from the secret page. The identity must be explicitly destroyed/wiped and cannot be generated a second time on the same live object. Kernel sandbox T-046 confirmed closed descriptor count, non-dumpability, signing and cleanup with UBSan on Linux 6.18.57. This is key custody, **not protection against a root process able to ptrace, inject syscalls or detach LSM policy**.

`tests/enrolled-handshake-test.c` forks **before** generating either identity. The broker generates its private signing key inside secretmem; the owner generates its own Ed25519 key separately. The parties exchange **only public pins over pre-arming trusted pipes** and then run the signed X25519 handshake and encrypted messages over a different AF_UNIX socketpair. T-047 passed. This is a prototype of trusted enrollment, not a real-world remote owner pin provisioning service. A future production broker must perform pin enrollment and sealing in the **same process** before any DEK is released; restart requires a new identity and owner pin unless a separately tested key custody system exists.

T-048 introduced a third, active relay process between two AF_UNIX sockets. It flipped the broker X25519 public key, owner challenge or owner's Ed25519 authorization signature before forwarding. In all three tests the handshake refused to complete; isolated UBSan tests passed. The relay could still deny service; availability is outside the confidentiality boundary. This does not validate privileged root control over BPF LSM links.

## Experimental mutually authenticated connection handshake (T-045)

`src/secure_handshake.c` is now a **real AF_UNIX two-process handshake primitive**, rather than only an in-memory simulation. It takes explicitly pre-pinned owner and broker Ed25519 public identities as parameters and assumes signing keys are already held in trusted memory. The owner sends an unpredictable 32-byte challenge; the broker signs the challenge, exact expected measurement, its ephemeral X25519 session key, and identity. The owner validates this Ed25519 proof using its independent broker pin before sending its own fresh ephemeral X25519 public key and Ed25519 authorization, which binds **both pinned identities, both ephemerals, challenge and measurement**. The broker verifies the owner against the volume-pinned Ed25519 public key. Both peers then derive a transcript-bound directional AES-GCM channel, send/verify encrypted `BROKER-READY` and `OWNER-READY`, and only then accept application frames.

T-045 used an actual Linux `socketpair(AF_UNIX, SOCK_STREAM)` across a fork, including encrypted request and response and wrong pinned identity/measurement negative controls. The test is isolated from the production broker and uses OpenSSL-based crypto shims. *No live broker identity has been pinned before hostile root or stored safely in a sealed process.* The actual `src/broker.c` / `src/owner.c` CLI does not call the handshake module yet. Production remains **disabled**, not merely missing an optional feature.

For production the broker signing key and channel keys must be allocated inside protected memory before the post-arm root adversary arrives; a root-readable file containing that private key destroys authentication. Plan an explicit pre-arm enrollment phase and operator-confirmed out-of-band broker public key pin, with irreversible sealing in the **same process** and a fresh identity/pin required for each new process lifetime. Do not treat kernel reboot or process restart as maintaining identity without tested key custody.

## Experimental encrypted AF_UNIX transport

`src/channel_socket.c` now serializes the verified AEAD frames over blocking AF_UNIX `SOCK_STREAM` file descriptors. It sends exactly `13-byte header | ciphertext | 16-byte tag`, handles partial reads/writes and `EINTR`, rejects lengths above `ARCUM_CHANNEL_MAX_PLAIN`, and destroys the channel key/counter state on truncated, tampered, oversize or I/O-error frames. The caller must close the socket after failure, because any partial write makes stream resynchronization and nonce accounting unsafe.

**T-044** tested this transport with a real Linux `socketpair(AF_UNIX, SOCK_STREAM)` and OpenSSL EVP shims: encrypted request and reply, empty frame, split writes, truncated header, oversize header and altered GCM tag. The isolated test passed under UBSan. No protected broker is using it yet: `src/broker.c` still contains only the older lab plaintext interface, and production's legacy handler is explicitly denied. Identity provisioning and live handshake verification must be implemented before integrating this into any key-handling daemon.

## Key hierarchy

- Owner X25519 public key wraps the volume DEK at `init` (`arcum-zero-dek-wrap-v1`, AAD `ARCZ-WRAP-v1`).
- On unlock the broker publishes a session X25519 key and the measurement.
- The owner checks the measurement, signs the canonical unlock message with Ed25519, and wraps the DEK to the session key (`arcum-zero-session-wrap-v1`, AAD `ARCZ-SESSION-v1`).
- The broker verifies the signature before unwrap. Nonces are single-use. Replay returns `ERR replay` and does not halt. A bad signature, a bad volume tag, a changed binary, or a changed policy zeroes the secret page and exits.
- Volume AEAD is AES-256-GCM implemented in `src/aead.c` and checked against OpenSSL. The schedule is built in a fresh `memfd_secret` scratch. On AES-NI the expand and the block function are noinline asm: round-key bytes go into XMM and into that scratch, not into a C stack array. A per-step single-step of `GET` reported a 16-byte half in XMM and did not report the stack (T-020). The earlier portable state array did report the stack (T-017). After the call, a scan of readable mappings did not find the 32-byte DEK. XMM during the instruction is still visible to a tracer.

## Measurement

SHA-256 over:

```text
arcum-zero-measure-v1
image=<sha256 of the executable path>
volume_stable=<sha256 of the first 180 header bytes>
policy=<sha256 of the policy manifest>
gate=<sha256 of the canonical probe line sampled at daemon start>
profile=<lab|production>
```

The stable header prefix is the magic, version, owner public keys, and the at-rest wrap. Object ciphertext is outside it, so a `PUT` does not change the measurement. Replacing the binary path, the policy file, or those 180 bytes does, and the daemon halts on the next command.

## Inward controls

After the socket is bound, the broker installs a seccomp denylist for `ptrace`, `process_vm_readv`/`writev`, module load, kexec, mount, `bpf`, `perf_event_open`, `io_uring_setup`, and related calls. A test hook confirms `ptrace` from inside the broker returns `EPERM`. This does not stop an outside tracer. It stops a compromised broker from using those calls.

Core dumps are disabled (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`). `SIGTERM` zeroes the secret page and records a wipe marker. `SIGKILL` cannot be caught. That is an availability residual, not a confidentiality proof.
