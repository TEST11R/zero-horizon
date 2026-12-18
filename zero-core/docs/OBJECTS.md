# Objects

Object-centric rule: name the asset, every path that can reach it, and the control on that path. A control that was not tested is not listed as enforced.

## `owner_keyfile` (T-076/T-077)

- Owner Ed25519 and X25519 keys are parsed from exactly 64 lowercase hex bytes, optional final LF, via `arcum_owner_read_key32()` with bounded zeroized local buffers. Private files must be owner-controlled, mode 0600 or narrower, regular, single-link and final-no-follow; errors zero the caller's key buffer. Exact module/test passed GCC -Werror ASan/UBSan as root and UID 65534.
- `arcum_owner_write_new_key32()` writes exactly 64 lowerhex+LF to a *new* O_EXCL file, checks complete write, mode 0600, file fsync and parent-directory fsync. Keygen also preflights all four existing identity paths. Existing signing/decryption keys are never truncated. Exact module and fsync fault-injection tests passed as root and nobody.
- A failed fresh keygen can leave newly created partial identity files, but should not destroy an existing key. Full keygen application integration has not run on a sealed guest.

## `bounded_input_file` (T-078)

- `arcum_read_file(max)` accepts exactly max bytes after EOF, rejects max+1 even if max is less than 4096, clears returned pointer/length on errors and scrubs its allocation. Rejects final symlinks and nonregular files.
- `tests/read-file-limit-test.c` checks zero, one, 32, 4095/4096/4097, 65536 boundary, off-by-one and symlinks. Exact test plus source-equivalent extracted reader passed GCC ASan/UBSan as root/UID 65534, not yet the full linked util.c target.
## `remote_owner_object_transport` (T-075)

- `scripts/owner-remote-object.sh` creates a private local SSH Unix socket forward using strict OpenSSH host-key controls, reads owner-side enrolled pin/measurement, checks key permissions, and runs the local signed `arcum-owner auth-put/auth-get`.
- The owner private key and plaintext object stay on the local machine; neither file is passed to SSH as a remote argument. New GET outputs are local and must not exist.
- `tests/owner-remote-object-test.sh` passed exact source code tests with simulated Python AF_UNIX SSH and local owner CLI, and malformed enrollment/SSH-option/key-mode controls. Genuine separate-VPS cryptographic exchange is NOT RUN.
## `root_link_adversary_verifier` (T-073)

- The disposable test establishes an **unsealed root ptrace success baseline** before installing its own BPF LSM link. If pre-arm tracing fails, the result is BLOCKED rather than crediting Arcum with unrelated Yama/LSM denial.
- `scripts/verify-link-t073.py` parses `LINK_RESULT`, recognizes real link removal and ptrace bypass as EXPOSED/FAIL, never PASS; missing results/unsupported rights are BLOCKED.
- `tests/verify-link-t073-test.py` passed exact-source portable checks for duplicate/malformed outputs, exposed, denied, no log and signal/Boolean controls. The actual guest BPF detach remains NOT RUN.

## `owner_output_file` (T-074)

- `src/owner_file.c` exports `arcum_owner_write_new_object()`, used by production owner `auth-get`. Only NEW `0600` files, O_CREAT|O_EXCL|O_NOFOLLOW, complete checked write, file fsync and containing-directory fsync return success.
- Direct exact-source `tests/owner-object-file-test.c` covers bytes, permissions, existing-path and symlink refusal; `tests/owner-file-fsync-test.c` injects file and directory EIO with GNU `--wrap=fsync`.
- Both passed GCC `-Werror -Wpedantic` with ASan/UBSan and as unprivileged UID 65534. A real signed sealed guest GET remains NOT RUN, and owner local-root compromise remains out of scope for these file hygiene tests.

## `authenticated_object_client` (T-071)

- The owner-side `auth-put` command signs a fresh broker channel handshake to the pinned Ed25519 identity, validates the expected measurement, enforces the 256-KiB single-frame text request budget, and sends a binary object encoded as lowercase hex.
- `auth-get` establishes another authenticated channel after KEY_HELD, requires exact counted `OK pt=<lowercasehex>\\n`, and creates a new owner-local `0600` output via `O_EXCL|O_NOFOLLOW` plus fsync. Existing/symlinked output paths are rejected, never overwritten.
- `tests/owner-object-reply-test.c` passed against the exact standalone parser under ASan/UBSan. `tests/owner-object-file-test.c` passed with the extracted source-equivalent output helper. Full `src/owner.c` and guest object exchange are NOT RUN here.
- `src/guest_boot.c` emits `OBJECT_RESULT` after sealed PUT/GET, binary byte comparison and wrong-pin GET attempt. `scripts/verify-guest-t071.py` has strict synthetic positive/negative tests and refuses a missing guest log as BLOCKED.

## `disposable_bpf_link_adversary` (T-072)

- A separate root-only, PID-1, kernel-boot-tagged disposable guest test creates its OWN protected child, its OWN frozen maps and ptrace/kill links, and uses the test-only ptrace link ID getter.
- Root then attempts BPF_LINK_GET_FD_BY_ID and BPF_LINK_DETACH on the test link and retries ptrace. `LINK_RESULT=EXPOSED_ROOT_DETACHED_PTRACE_LSM` is a security failure; BLOCKED outcomes do not mean protection passed.
- The exact test file passed local strict syntax; static stub run as ordinary host returned 77 before any BPF action. Actual privileged kernel detach result is NOT RUN.
## `bounded_get_reply` (T-067)

- Ordinary broker STATUS/error replies use a small 512-byte stack buffer, not the former 700-KB response stack array.
- GET uses one allocated `8+2*object_len` byte response, containing `OK pt=`, lowercase hex, LF and NUL. Broker wipes plaintext before sending and the encoded response after the send attempt.
- `src/rpc_reply.c` and `tests/rpc-reply-test.c` passed exact-blob GCC ASan/UBSan tests with empty, binary, authenticated-limit, full lab-size and invalid-input cases.
- The encoded payload is still plaintext inside the process until transmitted. This is memory-lifetime minimization, not protection from root with successful ptrace or kernel-control access.

## `ordered_volume_put` (T-068)

- `write_full()` now rejects a nonempty zero-progress write to avoid a permanent busy loop; interrupted and short writes remain retryable.
- `volume_put()` fsyncs newly appended encrypted ciphertext before writing the new authenticated index to the original volume header, then fsyncs the updated header.
- Exact test source with a locally extracted source-equivalent write loop passed GCC ASan/UBSan for zero write, EIO, EINTR, short writes and zero-length.
- The header rewrite is not atomic and cannot prevent crash-time damage or hostile-root rollback of valid ciphertext snapshots. No live system power-cut test is claimed.

## `nonce_journal` (durable local UNLOCK replay record, T-065)

- Format: private regular file `<runtime>/nonces`, one lowercase 64-hex SHA-256 digest plus LF per record; existing compatible journal records are retained.
- `seen`: only ENOENT means no journal yet; any other open error, malformed/truncated record, nonregular/symlink/hardlink, wrong owner/mode or size beyond 8 MiB fails closed. It scans **every** record, even after seeing a duplicate.
- `commit`: appends exactly one full record, requires `fsync` of file data, and on first creation `fsync` of runtime parent directory. Short writes/sync failures refuse a successful UNLOCK. Single broker process provides serialized writer semantics.
- `tests/nonce-journal-test.c` and `nonce-journal-fault-test.c` passed using exact GitHub source under ASan/UBSan, including UID 65534, T-065.
- This is a host-writable local file, **not** a cryptographic freshness anchor against external root. A previously valid journal can be replaced by root if kernel outward enforcement does not prevent it.

## `oversize_get_error` (exact authenticated RPC bytes, T-066)

- The canonical string is `ERR response-too-large\n` with one actual LF terminator, exported by `arcum_rpc_get_oversize_error()`.
- The broker uses the function rather than embedding double-escaped text. Pure byte-level tests passed under ASan/UBSan, T-066; the actual production socket response remains unverified.

## `remote_owner_custody` and `trusted_owner_header` (T-063)

- **Owner-local private secrets:** Ed25519 and X25519 private keys stay in owner-controlled storage, never copied to the broker VPS. The separate machine holds a trusted 4096-byte header with the wrapped DEK, an independently enrolled broker Ed25519 pin and an expected measurement.
- **Broker-side:** The actual Arcum signing secret remains in its closed-FD `memfd_secret` mapping. SSH provides a forward from the owner's private Unix socket path to the broker's remote Unix socket, but neither SSH nor the remote root is trusted to determine the broker pin.
- **Authorization:** Local `arcum-owner auth-unlock` verifies the broker's signed handshake and sends a DEK wrapped to the authenticated session. Its key files never appear in the SSH argv or remote copy operation.
- **Verification:** `tests/owner-remote-unlock-test.sh` passed with a simulated SSH/owner listener and malformed input tests (T-063). No actual cryptographic remote unlock or root challenge has yet run.

## `authenticated_text_rpc_budget` (T-064)

- 256-KiB maximum AEAD plaintext frame, now matched by a bounded, wiped heap request buffer in the production broker.
- Text GET: `6 + 2*object_bytes + 1` frame bytes; upper bound 131,068 object bytes. Too-large reply returns `ERR response-too-large`.
- Text PUT: `9 + name_length + 4 + 2*object_bytes` frame bytes; maximum 131,065 object bytes for 1-byte name, 131,034 for 63-byte name.
- `src/rpc_budget.c` and `tests/rpc-budget-test.c` passed exact-blob GCC/UBSan unit testing. Full broker request/response integration remains untested. Binary streaming/chunking is not implemented.

## `authenticated_owner_receipts` (owner-side security boundary)

- `SESSION` reply must be exactly `OK pub=<64 lowerhex> measurement=<64 lowerhex>\\n`. The expected measurement must match the independently pinned owner expectation; failure clears the public-key output.
- `UNLOCK` succeeds only on `OK state=KEY_HELD\\n`, not an arbitrary `OK` prefix. Hidden NULs, suffixes and other signed-but-wrong responses fail.
- `src/owner_reply.c` is pure/portable; its exact committed GitHub test and parser files passed local GCC with UBSan (T-060). Live guest production unlock with these new changes is NOT RUN.
- Incoming production request buffers and used plaintext GET reply bytes are wiped immediately after processing (T-061 source implementation; no runtime verification on sealed host).
- AppArmor profile readback now checks an exact byte-counted `arcum-broker (enforce)` label, accepting only harmless terminal whitespace or one final NUL (T-062 source-equivalent test PASS; real profile transition NOT RUN for these changes).

## `read_only_volume_get` (least-privilege handle)

- `volume_get()` acquires an `O_RDONLY|O_NOFOLLOW|O_CLOEXEC` encrypted-volume descriptor. It does not request write permission merely to decrypt an object.
- `volume_put()` explicitly acquires `O_RDWR|O_NOFOLLOW|O_CLOEXEC`, preserving update behavior.
- Both paths validate the volume header and return integrity errors for malformed metadata.
- Test T-058's source-equivalent unprivileged child confirmed read-only access, denied write access and symlink refusal; the actual linked GET/PUT DAC regression remains NOT RUN.
- Read-only local file handles do not stop a different privileged host-root process from mutating or reverting ciphertext.

## `authenticated_index` (persistent encrypted metadata)

- A zero-object index is **still authenticated AES-GCM ciphertext**, 8 bytes of count/reserved fields. Mutable on-disk `index_ct_len=0` is invalid, not shorthand for an empty index.
- `decrypt_index()` must authenticate the tag before exposing any object count; accept only lengths from 8 through the configured maximum and require `ct_len == 8 + count*REC_SIZE` after tag verification.
- An untrusted header edit changing the length to zero previously produced false NOTFOUND/empty-index semantics (T-057). The corrected code returns `AR_INTEGRITY` and prevents an update from reinitializing metadata without checking its original index.
- `make test-volume-integrity` exercises a disposable actual volume and malformed length/tag/ciphertext. Local source-equivalent AES-GCM unit tests passed; the full repo-linked target remains NOT RUN.
- Whole-volume rollback of an old valid authenticated ciphertext snapshot is an unresolved separate freshness problem; a remote owner-held monotonic checkpoint may provide a software-only alternative.

## `volume` (persistent)

- Path: the file passed to `arcum-broker init`. Mode `0600`. Symlinks are refused (`O_NOFOLLOW`, and `EEXIST` on a symlink is treated as a symlink).
- Bytes: header (4096) plus appended AES-256-GCM ciphertext. Object names are `[A-Za-z0-9._-]{1,63}`. No client-supplied filesystem path is opened.
- At rest the DEK is wrapped to the owner X25519 key. The first 180 bytes (magic, version, owner pubs, wrap) are the measurement's stable prefix.
- Tested: a known plaintext marker was absent from the raw file after `PUT`. Flipping the last ciphertext byte made `GET` fail and halted the broker.

## `dek` (runtime)

- Lives at offset 0 of a `memfd_secret` mapping in the broker. The fd is closed after `mmap`. Not written to the state file, the socket directory, or the volume.
- Reachable by the broker process itself, and by anything that can make the broker execute a `write` of that mapping. Outside reads fail (T-002, T-014). A tracer who redirects RIP to a `syscall` insn copies the 32-byte DEK out because `write` is not on the seccomp denylist (T-021). During `GET`, AES-NI asm kept the schedule in secretmem; a per-step single-step scan reported a 16-byte half in XMM and did not report the stack or the heap (T-020). The previous portable state array did report the stack (T-017). `PTRACE_POKEDATA`, `process_vm_writev`, and `/proc/pid/mem` `pwrite` did not change the secret byte (T-015).
- A core of a dumpable process contained the secret canary even with `MADV_DONTDUMP`. The broker sets itself non-dumpable and denies `prctl`. `PTRACE_GETREGS` still succeeded, so a tracer who single-steps a cryptographic operation can still observe the key. That residual is why production mode will not arm without an LSM that denies ptrace.

## `measurement`

- Not secret. Printed by `MEASURE` / `SESSION`. The owner signs it. The broker pins the owner's Ed25519 public key in the volume header at init.
- Changing the binary path, the policy manifest, or the stable header changes the measurement and the next command halts.

## `owner keys`

- `ed25519.priv` and `x25519.priv` are created by `arcum-owner keygen` in a mode-`0700` directory, mode `0600`.
- They are not stored in the volume. The volume holds only the public keys.
- The owner tool is assumed to run where the operator accepts that those files exist. It is not part of the sealed broker.

## `broker.sock`

- Unix stream socket, mode `0600`, under runtime directory mode `0700`. **Host root bypasses those mode bits.**
- Previously, any connected client could send `GET` after unlock and receive plaintext, or `PUT` to change objects. Neither was independently owner-authenticated. `SESSION` returns an unauthenticated ephemeral public key and measurement, so a fake endpoint can potentially substitute its key during owner unlock.
- **Current branch:** All legacy production RPC commands are denied (including `SESSION`, `ZERO`, `STATUS`, and `MEASURE`), and production arming itself is disabled pending an authenticated pinned-key session channel. Lab mode retains old behavior only for testing.
- Required controls: pre-pinned broker signing identity provisioned before adversarial root, fresh challenge proof, AEAD-protected request/response, replay defense, and matching server/client key confirmation. No claim of protection until independently tested.


## `lab_authenticated_status` (executable-level test interface)

- Producer: `arcum-broker-test --profile lab --auth-test` only. Compiled only with `ARCUM_TEST_HOOKS`, not as a production broker feature.
- Identity: ephemeral broker Ed25519 private seed in `memfd_secret` and public test enrollment pin at `RT/broker-auth-pin.hex`. The file contains a public key and is **not** a trustworthy source if read after hostile root has arrived.
- Verifier: `arcum-owner auth-status --broker-pin PIN --expect MEASUREMENT` with the owner's signing key; broker validates owner public key from the volume header.
- Exchange: authenticated handshake, encrypted STATUS command and encrypted `OK profile=lab authenticated=test-only ...` reply. No encrypted GET/PUT/UNLOCK exposed; legacy plaintext lab socket commands remain available in **ordinary lab mode only**. The `--auth-test` fixture is binary-only and refuses legacy commands.
- Test state: T-050 actual code and regression harness committed but NOT RUN as full binaries; T-051 isolated owner-client socket test PASS. No live post-arm root confidentiality claims.

## landlock_policy_and_volume (inward exact-object grants)

The regular policy manifest receives READ_FILE only, so the broker can hash it after arming. The encrypted volume receives READ_FILE, WRITE_FILE and ABI-supported TRUNCATE on its exact inode, not its parent directory. Runtime retains broader write rights for state/nonce/socket metadata.

The additive runtime rule requires both policy and volume to live outside that writable subtree. The portable layout gate denies overlapping paths, missing files, final-component symlinks and policy-volume hardlink aliases. Local pure C layout tests pass (T-056); actual Landlock kernel enforcement is BLOCKED on this sandbox by ENOSYS (T-055). Outward root containment is not established by this rule.

## `ephemeral_broker_identity` (pre-arming secret object)

- Private Ed25519 seed: generated before hostile root access and placed in an anonymous-to-userspace `memfd_secret` mapping; FD closed immediately to prevent `pidfd_getfd` duplication. No persistent private-key file is created by `src/broker_identity.c`.
- Public Ed25519 key: released for **trusted owner pinning before arming only**. Its provenance must be authenticated independently of the potentially hostile socket it will later protect.
- `PR_SET_DUMPABLE=0` and zero core limit applied. Test T-046 confirms these primitive behaviors locally. No actual protected daemon lifecycle is integrated yet.
- If the process exits or identity is wiped, operator must enroll a new pin. Persistence without a trusted hardware key store is not assumed.
- Residual: root with ptrace capability can still observe signing intermediates or force the process to disclose memory; both BPF LSM and AppArmor enforcement plus self-protection need successful root-adversarial validation.

## `owner_channel` (experimental runtime protocol objects)

- A pre-pinned broker Ed25519 identity is required; the private key must not remain on a root-readable file after arming. **No live broker identity has been provisioned yet.**
- The owner Ed25519 key is already pinned by the volume header; owner authorization transcript binds both identities, measurement, challenge and both X25519 ephemerals (`src/owner_auth.c`).
- A channel state contains two independent AES-256-GCM keys, transcript hash and 64-bit send/receive counters (`src/channel_frame.c`). After verification, the broker must keep these in protected runtime memory, never persist or reuse them across process restarts.
- Tests T-038–T-041 establish only isolated algorithm behavior, including roundtrip of encrypted GET and response and rejection of the tested tampering and replay.
- These objects are **not yet connected** to actual broker RPC or owner CLI. Production remains disabled.
- In the current version root can still attack BPF LSM links and the host/hypervisor; no software-only guarantee about a compromised kernel follows.

## `authenticated_socket_frames` (experimental, not broker-integrated)

- `src/channel_socket.c` wraps `arcum_channel_seal/open` in bounded exact-read/exact-write AF_UNIX stream operations. It carries binary authenticated ciphertext, not plaintext commands.
- Unexpected EOF, invalid length, GCM failure, or transport error wipes the channel keys and counters; the caller must close the socket instead of attempting to resynchronize. Body size is limited to 256 KiB, including no extra allocations based on unbounded attacker length.
- T-044 used actual Linux socketpairs with source-equivalent local code. This is not an active production broker endpoint, and no post-root attack against a live daemon was carried out.
- On the eventual live implementation, decrypted plaintext must remain in memory protected by the already-verified kernel seal, and every command must be backed by the volume-pinned owner identity.

## `policy and image`

- `enforcement/policy.manifest` is hashed into the measurement.
- The daemon hashes its own executable path on every command. Deleting that path and replacing it with other bytes halted the running broker in the suite (the inode of the running image can stay mapped; the path no longer matches).

## `bpf_policy_maps` (runtime enforcement state)

- `sealed`: BPF array map with state 0/1. `pids`: BPF hash map listing protected target PIDs. The enforcement hooks read both.
- Access paths: kernel BPF map IDs, broker-held FDs, and optional bpffs pins (`/sys/fs/bpf/arcum/sealed` and `pids`). Root with BPF authority can retrieve map references independently of file permissions.
- Mitigation implemented on the engineering branch: create both maps with `BPF_F_RDONLY_PROG`; allow broker initialization by syscall; then freeze both maps with `BPF_MAP_FREEZE` during successful arming. Non-writability is verified before key release.
- Evidence: T-028 to T-031 validate the constituent primitives on disposable maps in Linux 6.18.57, *not yet against the live Arcum LSM hooks*.
- Residual: BPF link detach, pin removal/replacement, and broader kernel privilege are not blocked by these controls. The entire seal must still fail its production claim if an adversary can remove its enforcement.

## Not objects yet

Firecracker guest RAM, a guest rootfs, and a vsock channel into the guest. The launch script refuses to start without `ARCUM_KERNEL` and `ARCUM_ROOTFS`. No guest was booted in this revision, so no guest object is claimed.
