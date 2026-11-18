# Arcum Zero

**Mission:** Build a software-only, cryptographically protected execution environment (prefer Firecracker microVM + jailer) on a stock Ubuntu/Debian KVM VPS such that a live root user on the same kernel (arriving after arming, without the owner's key) cannot read, inspect, enumerate, or control anything inside it.

This is a same-kernel design. It does **not** claim protection against a kernel exploit, the VPS provider/hypervisor, snapshots, console access, pre-arming compromise, or pure denial of service (stop/freeze/starve). Those remain explicit residuals.

Hardware confidential computing (SEV-SNP, TDX, etc.) is out of scope for the current investigation. We do not have the hardware and are not designing around it.

Build and test: `make` and `make test`. Layout and the arming sequence are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), [docs/OBJECTS.md](docs/OBJECTS.md), and [docs/ARMING.md](docs/ARMING.md).

## Project Record

Every project update must maintain exactly these two top-level tracking points. Keep them current. Proposed methods never count as tested methods.

### 1. Checkpoint

Durable record of project state and decisions.

For each checkpoint record:
- **Date and revision**
- **Current stage:** planned / in progress / implemented / validated / blocked / deferred
- **Completed:** concrete deliverables that exist in the repository
- **Outstanding:** next work, dependencies, blockers
- **Decisions and rationale:** selected architecture, rejected alternatives, and why
- **Risks and residuals:** assumptions, known limitations, unresolved threats
- **Next checkpoint:** measurable acceptance criteria

Do not mark a design or component complete merely because it has been proposed or documented.

### 2. Tryouts (Tested Methods and Results)

Durable evidence ledger of methods actually attempted. Not a list of ideas.

For every tryout record:
- **ID and date**
- **Target:** VPS provider/type, OS and kernel version, virtualization mode, relevant configuration
- **Threat/action tested:** exact adversary capability and operation
- **Method:** implementation, command, configuration, or harness revision
- **Expected result**
- **Observed result:** exact outcome, exit status, logs, reproducible evidence
- **Verdict:** PASS / FAIL / PARTIAL / BLOCKED / NOT RUN
- **Interpretation:** what the result proves and, equally importantly, what it does not prove
- **Residual risk / follow-up**
- **Evidence:** links to artifacts, reports, CI runs, or commits

Distinguish a successful test execution from a successful security result. A test that could not run is BLOCKED or NOT RUN, never PASS. Never fabricate results or generalize a single VPS result to all providers or kernels.

## Checkpoint — 2026-11-18, thirty-fifth implementation revision (separate-machine owner object transport)

- **Stage:** the other builder's post-T-059 owner-reply, AppArmor label, nonce journal, frame budget and stream-send changes are now on the production broker and were re-run in the Debian 6.1 guest (T-070). First boot halted at `UNLOCK` because the new nonce journal `fsync`s the runtime directory and the AppArmor profile allowed `/run/**` but not opening `/run` itself. After adding `/run/ rw`, the same guest reached `KEY_HELD` with plaintext refusal, bad-pin refusal, strict `OK state=KEY_HELD` receipt, AppArmor `(enforce)`, frozen BPF maps, and root attach/`process_vm_readv` denied. This host is still not sealed. No Firecracker microVM was started. The owner private key was still a file on the guest disk.
- **T-071 authenticated object client and guest sealed GET/PUT:** Continued directly from Builder 2's merged `0db017a` T-070 production guest. Added `arcum-owner auth-put` and `auth-get`, both making a fresh pinned Ed25519/X25519 authenticated channel to an already-KEY_HELD broker. PUT enforces the single-frame text budget and exact `OK\\n` receipt; GET accepts only counted canonical lowercase hex `OK pt=<hex>\\n`. GET writes to a NEW `0600` owner-local file using O_EXCL/O_NOFOLLOW, checks full output/fsync, refuses overwrite/symlinks and wipes plaintext. The Debian `src/guest_boot.c` harness now, **after** sealed KEY_HELD, PUTs and GETs a binary test fixture (includes 0x00, 0xff), verifies byte equality and private file mode, and rejects a wrong-pin GET; it prints a separate `OBJECT_RESULT` without modifying T-070's `RESULT`. `scripts/verify-guest-t071.py` requires both records; missing evidence exits 77 BLOCKED and observed failure exits 1. **Actual local PASS:** exact parser source/test matched GitHub hashes `91b3cc515898e9b29a0f318eb3a23191c2fc5d96`/`05cc5c3ddf2c958c0d7b0211f99ab02d461a530d`, compiled with Arcum's `-D_GNU_SOURCE`, `-Werror -Wpedantic -fsanitize=address,undefined`, passed binary, invalid, frame-boundary tests. The exact owner-output-file test `a42ccb869ac303d210b05f453c00af5483db8971` passed with a source-equivalent extracted writer (not full owner.c). Exact Python verifier files `f45c58dd20c304d123388b7436142ba423c6c883`/`6d30de0c285b9c951aee4b4fc50b27c5f6a988cb` passed synthetic positive/negative and missing-log BLOCKED tests. **NOT RUN:** linked full owner CLI, real updated Debian guest, signed object PUT/GET or external-owner VPS. Evidence `tryouts/2026-11-18/guest-t071-object-evidence.log`.
- **T-072 destructive BPF link-detachment attack, safe isolated harness only:** Added `tests/guest-bpf-link-detach.c` as `bin/arcum-link-detach-guest`, built with `-DARCUM_LINK_TESTING`, but deliberately NOT invoked by normal `make test`. It MUST be PID 1 as root in a **separate disposable guest**, explicitly invoked with `--disposable-pid1` and boot kernel marker `arcum.link_detach_disposable=1`. It creates its OWN protected test child/LSM links, freezes the OWN maps, checks initial ptrace denial, gets its OWN ptrace link FD by link ID, tries `BPF_LINK_DETACH`, and retests ptrace. `EXPOSED_ROOT_DETACHED_PTRACE_LSM` is a **security failure**; lack of BPF permissions/unsupported operations are BLOCKED, NOT PASS. The exact source blob `2da5c454eb7286c1d6b7ed9ca283ba9704a4b4dc` passed local strict `-D_GNU_SOURCE -Werror -Wpedantic` syntax and static link with seal stubs; running on this ordinary host returned 77 BLOCKED **before any BPF syscall**. The **actual guest link attack is NOT RUN**. No Firecracker/provider-host confidentiality is claimed. Linux documents link fd acquisition/detachment separately from frozen-map controls; see `tryouts/2026-11-18/bpf-link-detach-t072-preflight.log`.
- **Builder coordination and safety:** Changes are on `engineering/t071-sealed-object-and-link-adversary` based exactly on main `0db017a`; no history rewriting. Full same-guest signed GET, real BPF link detach and root-versus-provider memory tests still require a suitable disposable KVM guest. All protections remain software-only, with no TPM/SEV/TDX requirement.
- **T-073 BPF root-attack correctness and fail-closed verdicts:** Added a pre-arm negative control in the disposable PID-1 BPF link test: root must successfully `PTRACE_ATTACH` and detach its own test child **before** Arcum BPF hooks are installed. If already denied by Yama, another LSM or missing privileges, report `BLOCKED_PREEXISTING_PTRACE_DENIAL` rather than falsely crediting Arcum. Added `scripts/verify-link-t073.py` and `tests/verify-link-t073-test.py`: a confirmed detached Arcum link (even if another LSM still prevents ptrace) is `EXPOSED`/exit 1; no guest log/unsupported BPF privileges are BLOCKED/exit 77; malformed/duplicate JSON is FAIL. **No synthetic scenario is called a real guest security PASS.** Local exact Git blob `1d3f345d9f8c2f83def24de426e1db54006b5866` compiled under GCC `-D_GNU_SOURCE -Werror -Wpedantic` and static-link test stubs, ordinary-host execution returned 77 before BPF. Exact Python blobs `af9e5ac3a13b5ecd1eaf9ff6118696bf507c0332`/`c775250d3a1a15d5eee65ba6735dee6b929ac20c` passed synthetic exposed/blocked/duplicate controls. T-071 guest verifier was tightened so executable exit 127, signals >=128 and Boolean stand-ins do not count as a real wrong-pin refusal; its exact updated files `b0d6a8f8fb807e3f4849fe7c27527db1844adf32`/`29f70d43a3e467064018be21134cc0c151b4023c` passed the extended Python suite. **NOT RUN** actual guest link detachment, whole broker or outer-host attack.
- **T-074 exact production owner GET output durability:** Refactored owner-local file creation from a static function in `src/owner.c` to directly compiled `src/owner_file.c/.h`, linked into production `arcum-owner` and two portable/full tests. New-only `0600` `O_CREAT|O_EXCL|O_NOFOLLOW`; refuses overwrites/symlinks/invalid data, checks full write, `fsync(file)`, close and `fsync(parent directory)` before reporting success, with best-effort cleanup on any failure. `tests/owner-object-file-test.c` now links the actual production module (not a source-equivalent extracted helper); `tests/owner-file-fsync-test.c` injects EIO on file and directory fsync and requires failure. **Actually PASS:** exact source/header/test Git blobs `18c813da9120cccd4ab5518cf069eb4a8bdf89de`, `cd8db233e69d41f2e07d9e6da17d27a3ceff9550`, `92a21af381355a060d022b4c16bdfce80097223c`, `73649af30ddbe5f2c7af5fcb6e6b500091c85853`; GCC 14.2.0 `-D_GNU_SOURCE -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined`, tests exit 0 both UID 0 and UID 65534, no sanitizer diagnostics. **NOT RUN** entire signed owner executable or real guest authenticated GET. Evidence: `tryouts/2026-11-18/link-t073-and-owner-output-t074-evidence.log`.
- **T-075 owner-controlled remote signed object GET/PUT:** Added `scripts/owner-remote-object.sh` to invoke the T-071 `arcum-owner auth-put/auth-get` on an **owner-controlled separate machine** over a temporary strict OpenSSH Unix socket forward, without copying Ed25519 owner private keys, plaintext objects, or the DEK to broker VPS. Requires owner-local enrolled exact 64-lowercase-hex broker pin/measurement, private key mode without group/other access, valid object name, mode-specific local file paths, and safe SSH destination; invalid enrollment, symlinks, existing GET output or SSH-option injection are rejected before forwarding. The old remote unlock launcher was NOT changed. **Actually PASS:** exact script `725f131ef875a594b8370073ded3206483ddeeb3` and exact regression `97e7ec9c08f2d72059d2f9aed4c23ffef9b7e588`, both locally verified by `git hash-object`, passed `bash -n` and `timeout 20 bash tests/owner-remote-object-test.sh`, exit 0. Simulated Python AF_UNIX SSH and local owner stubs verified command selection, no private-key/plaintext local paths in SSH argv, binary 0x00/0xff fixture and fail-closed pin/key-mode/output/host checks. Wired into `make test-portable` and full runner. **NOT RUN:** genuine OpenSSH tunnel, separate owner/private-key host, real signed sealed broker PUT/GET, Firecracker or outer-host root test. Evidence `tryouts/2026-11-18/remote-object-t075-evidence.log`.
- **Stage (previous):** production arm is no longer a hard `owner-channel-required` stop. The broker generates an ephemeral Ed25519 identity in a closed-fd `memfd_secret` page, publishes only the public pin and measurement, refuses every plaintext production command, and serves `SESSION`/`UNLOCK` only after `arcum_handshake_broker`. A Debian 6.1 guest reached `KEY_HELD` on that path (T-059). This host is still not a sealed environment. No Firecracker microVM was started. The owner private key used by the harness was a file on the guest disk.
- **Completed:**
  - Integrated the branch handshake (`src/secure_handshake.c`, channel frames, broker identity) into `arcum-broker` and `arcum-owner auth-unlock`. `arcum_rpc_command_allowed` still denies plaintext production verbs. `arcum_production_owner_channel_ready` is true because that path is what the daemon runs, not because this kernel is sealed.
  - AppArmor load no longer treats a raw securityfs write as success. The guest parser loaded `enforcement/apparmor/arcum-broker` and the broker read back `arcum-broker (enforce)`.
  - BPF map freeze runs before the AppArmor transition. Under the enforcing profile, `bpf(2)` returned `EPERM` and `seal_arm` could not freeze (first T-059 attempt). After the reorder, the daemon logged `map state frozen` and then entered the profile.
  - Landlock exact-inode policy outside `/run` (`/arcum/policy.manifest`, `/vol/volume`) restricted the guest broker.
  - Host `make test-portable` and `make test-auth-lab` passed on this sandbox, including the forked handshake, the relay substitution test, and the lab broker/owner STATUS fixture. Two handshake tests had omitted `arcum_crypto_init()` and segfaulted on the real `dlopen` crypto; that call was added. They are not a production seal.
- **Parallel builder continuation from commit `df01d2e` (T-060):** New branch `engineering/owner-reply-validation-20261118` retains T-059's authenticated production owner handshake and the Debian 6.1 guest evidence. Found that `arcum-owner auth-unlock` accepted any reply starting with `OK` (including `OKAY`) and parsed `SESSION` with permissive `strstr/sscanf`. Added `src/owner_reply.c` to require the exact length-delimited SESSION grammar with the owner's expected 64-lowercase-hex measurement and the exact `OK state=KEY_HELD\\n` unlock receipt, and to reject hidden NUL or trailing bytes. `src/owner.c` now signs only the independently expected measurement and cleanses owner network and ephemeral-key buffers on return. `tests/owner-reply-test.c` is wired to `make test-portable` and the full runner. The **exact committed** parser and test source blobs (`10246ebbf845102b219732c7687e7ac3e59768df`, `cdc720d649708886389823c6a002965bbd302930`) were compiled locally on Linux 6.18.57 with GCC 14.2.0 `-Wall -Wextra -Werror -Wpedantic -fsanitize=undefined` and PASS, exit 0 without sanitizer diagnostics. Complete production owner CLI has NOT RUN here after these changes.
- **Plaintext residual reduction (T-061, extended in T-064):** Production `serve_production()` erases the decrypted request after each dispatch or failed receive. The original 8192-byte stack buffer was subsequently replaced in T-064 by one bounded heap allocation for the full authenticated frame; the buffer is wiped and freed on all normal connection-exit paths. `handle()` wipes the used plaintext GET response bytes immediately after the encrypted send attempt. IMPLEMENTED in source; no live broker memory-scrape test has run. This is defense-in-depth and cannot withstand a root adversary that regains ptrace at the moment of processing.
- **Exact AppArmor readback (T-062):** The earlier `arcum_apparmor_apply()` used prefix `strncmp` plus unrestricted `strstr("(enforce)")`, which could accept a different profile label. `arcum_apparmor_label_enforcing(current,n,"arcum-broker")` now requires the exact profile and enforce mode with read()-supplied byte length; it permits at most one final NUL (observed via `/proc/self/attr/current` returning `kernel\\x00` locally) and rejects hidden NUL suffixes, complain/unconfined labels or extra tokens. Portable `tests/apparmor-label-test.c` is integrated. Source-equivalent pure label validation passed locally with GCC UBSan; actual repo-linked test and live AppArmor profile transition NOT RUN after this change. See `tryouts/2026-11-18/owner-reply-apparmor-buffer-evidence.log`.
- **Remote-owner unlock without broker-host owner private keys (T-063):** Added `scripts/owner-remote-unlock.sh` so an owner-controlled machine retains its own Ed25519/X25519 private keys, independently enrolled broker public signing pin/expected measurement and trusted local 4096-byte wrapped-DEK header. The script uses a mode-0700 local Unix socket directory, `ssh -L local.sock:remote.sock` with strict host-key verification and fail-closed forwarding, then invokes local `arcum-owner auth-unlock` with the local header and keys. It refuses malformed pins, incomplete header, missing/unreadable private keys, group/world-readable owner private-key permissions, symlinked enrollment files and option-injection hostnames before connecting. **Actually tested:** exact committed launcher and socket-simulator harness blob hashes `a9e0ca63e6b35f1fec2ef3ad635cb9770fad0f19`/`7e2d1763b64b3525e8968426ab779fddee2c9e47`, both `bash -n` PASS; `timeout 20 bash tests/owner-remote-unlock-test.sh` PASS, exit 0. A stub SSH/owner is **not** a real authenticated remote broker unlock. This addresses the key-custody layout omitted by T-059, but no real remote owner VPS test or trusted broker pin-enrollment workflow has run. Evidence: `tryouts/2026-11-18/remote-owner-and-frame-budget.log`.
- **Production authenticated frame-size reconciliation (T-064):** Replaced fixed `char cmd[8192]` on the production channel with a bounded `ARCUM_CHANNEL_MAX_PLAIN+1` heap receive buffer, wiped and freed on all normal request/channel-close paths; this supports the full 256-KiB signed AEAD *request frame* instead of an accidental 8-KiB cap. Textual GET doubles object data with hex encoding, so a GET larger than 131,068 plaintext bytes now receives encrypted `ERR response-too-large` instead of silently failing a transport send. Added pure `src/rpc_budget.c` and `tests/rpc-budget-test.c`, linked into both brokers and portable/full suites. Exact committed blobs `0cd7c5c66ff0139277d15fad2d23e06450bf1aea` and `1286219259177efeace64e54fec3312c028949f3` matched local copies; GCC 14.2.0 `-Wall -Wextra -Werror -Wpedantic -fsanitize=undefined` test PASS, exit 0, no sanitizer diagnostics. A single text frame still cannot transport a full 256-KiB object; binary/chunked object RPC is an outstanding milestone. The updated real production broker binary has **NOT RUN** here.
- **2026-11-18 strict UNLOCK nonce journal and crash-consistent append (T-065):** The production broker formerly treated any `fopen(runtime/nonces,"r")` error as an unused nonce, ignored malformed/truncated records, and considered partial append writes successful with no `fsync()`. Implemented `src/nonce_journal.c/.h`, wired both production and lab broker UNLOCK into it, and added `tests/nonce-journal-test.c` plus GNU-linker `--wrap=fsync` fault regression to `make test-portable` and the full suite. A journal is a private single-link regular inode owned by the broker, with at most 8 MiB of exact lowercase-hex SHA-256 digest/LF records. Only ENOENT means no prior journal; corruption, symlinks, hardlinks, wrong mode/owner, incomplete writes, `fsync` and close failures are fail-closed. File fsync is required for each append; a newly created file additionally fsyncs the runtime directory entry. **Actually tested:** the EXACT GitHub source/header and BOTH tests were compiled with GCC 14.2.0 `-Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined`; both PASS exit 0, including as unprivileged UID 65534. Fault injection verified file/data and directory metadata sync error handling. Verified Git blob hashes `85f986b703bed138aca1b8b2181b976ced856be5`, `0033b379322e3ea33550a557dff70729c71a9dd4`, `b1209d9775f5d99db8f02a25b0e6c6e910cb8337`, and `040f5220c8918f9ae86d6467b9b5290cec8609e6`. **NOT RUN:** complete production broker build or live sealed guest UNLOCK using this revision. Local journal durability does not prevent hostile host root from deleting/replaying valid nonce history or entire encrypted volume snapshots.
- **2026-11-18 canonical authenticated oversized-GET error (T-066):** Discovered that the broker's `ERR response-too-large` error contained a literal backslash + letter `n`, not an LF byte. Replaced ad-hoc text with `arcum_rpc_get_oversize_error()` from `src/rpc_budget.c`, ensuring exactly `ERR response-too-large\\n` **with an actual LF**. Added byte-count, exact string and final-LF assertions to `tests/rpc-budget-test.c`. The exact pure C sources (Git blobs `047822bede26c23b84ac7f6985fe18974a7dfd70` / `e972a85a8acdb0b4a73b9a81bb6cf65dcd68cfb2`) compiled with matching channel constants using GCC `-Werror -Wpedantic -fsanitize=address,undefined` and PASS, exit 0. The complete production encrypted GET error path has **NOT RUN** on a sealed guest. Evidence for both: `tryouts/2026-11-18/nonce-journal-and-rpc-error-evidence.log`.
- **2026-11-18 bounded, single-copy GET response (T-067):** Removed the unconditional `char resp[700000]` from broker command dispatch, replacing it with 512 bytes for small status/errors. The old object GET encoded a heap plaintext-hex buffer and then copied it to the huge stack response, creating duplicate plaintext-hex residency. Added `src/rpc_reply.c` to allocate exactly `8+2*pt_len` bytes and produce a single `OK pt=<hex>\\n` response; the broker wipes the decrypted bytes before sending and scrubs the one response allocation on success/failure. The existing lab object cap of 256 KiB remains supported; authenticated one-frame GET is still limited as documented in T-064. New `tests/rpc-reply-test.c` in `make test-portable`/full runner; actual local `git hash-object` values for the exact C module `c2850a99487faa71989c739de88a090f86dffeea` and test `8e2c40c9957a650bbf71cd4737184b4163ce9fa1` matched GitHub blobs. GCC 14.2.0 with `-Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined` PASS, exit 0, no sanitizer diagnostics. **NOT RUN:** full compiled broker, signed GET under adversarial root or Firecracker KVM integration.
- **2026-11-18 volume write progress and ordered encrypted append (T-068):** `write_full()` in `src/volume.c` returned to its loop on a zero-byte `write`, potentially spinning forever; now returns error. `volume_put()` now separately `fsync()`s appended encrypted object data **before** publishing the updated AEAD index/header, then retains the header fsync. Added `tests/volume-write-progress-test.c`, which includes the real `src/volume.c` source and mocks `write` with section GC in the Makefile, covering zero progress, EIO, EINTR, one-byte partial writes and zero-length. Local run compiled the exact committed test source (Git blob `4271ded36064693b3d3440f60132f25095b227b0`) against a **source-equivalent extracted** `write_full` loop and PASS under GCC ASan/UBSan. **NOT RUN:** full source-linked test, real `volume_put` fsync injection, crash/power-cut or hostile-host-root volume access. The 4096-byte header remains in-place and NOT crash-atomic; old valid ciphertext rollback needs separately trusted owner freshness.
- **New evidence:** `tryouts/2026-11-18/get-reply-and-volume-write-evidence.log`; architecture, arming, object and threat-model documents updated. T-067/T-068 were committed without changing Builder 2's mainline `df01d2e`. New sources are wired to production/lab builds and test-portable/full suites; full linked builds remain unavailable on the current sandbox.
- **2026-11-18 complete Unix socket lab replies (T-069):** Audited `reply_send()` and found that the signed production path already retries partial writes, but the legacy lab plaintext branch made one `send()` call and returned success on any nonnegative count, even when only part of the potentially 524-KB GET response was written. Added `src/stream_io.c` with `arcum_stream_send_all(fd,data,len)`, retrying EINTR and short positive sends with MSG_NOSIGNAL, rejecting zero progress, I/O failures, invalid fd and NULL/nonempty input. Connected only the lab/plaintext broker reply path; the signed production channel is unchanged. Added `tests/stream-send-test.c` and linked module/test into Makefile, `make test-portable` and full regression. The **exact committed** source/test Git blob hashes `4a7f2a1c7a07ff8e83d8eb7091231196d6d795da`/`0a3c363e8dd61f6a7dd4ac0bfcdf3b5c9ce987b8` matched local copies, and GCC 14.2.0 `-Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined` test PASS, exit 0, no diagnostics. **NOT RUN:** complete broker executable, live 524-KB lab GET, stock VPS or hostile root. Evidence `tryouts/2026-11-18/lab-stream-complete-send-evidence.log`.
- **Builder coordination:** T-059 was performed by Builder 2 on a QEMU guest with an owner private key file inside that guest; do not misrepresent it as remote-owner enrollment, a jailed Firecracker box, a stock-host sealed boundary, or evidence that T-060–T-062 have executed on the sealed guest. This continuation uses a separate draft branch to prevent concurrent builder commits from being overwritten.
- **Outstanding:**
  - This host (`6.12.8+`, `CONFIG_SECURITY` off) still cannot seal. `production_capable` stays false here.
  - Outer-host root can read the QEMU guest's RAM. The guest is not a Firecracker jail.
  - Guest root who reads `/owner/ed25519.priv` can complete `auth-unlock`. The bad-pin result only shows a wrong pin fails. The pin file is written by the broker into the runtime during the same boot; it is not an out-of-band enrollment onto another machine.
  - BPF link detach, `force_sig`, and a `GET` trace under the seal were not run. `SIGKILL` was denied with errno 13 (`EACCES`) and the broker stayed alive; that does not identify which layer returned the errno.
  - Stock Ubuntu 22.04/24.04 and Debian 12 as this machine's own kernel.
- **Decisions and rationale:**
  - Do not leave production permanently refused once the channel the branch asked for is actually on the accept path. Do not treat readiness as a seal of this host.
  - Freeze maps before AppArmor. The profile is a useful confinement, and it also blocks the broker's own later `bpf(2)`.
  - Keep plaintext production RPC denied. Lab keeps the old verbs, explicitly not a seal.
- **Risks and residuals:** same-kernel root, hypervisor, snapshots, console, pre-arm compromise, guest RAM on the outer host, owner key at rest on the same machine, BPF link teardown, index rollback of a previously valid ciphertext.
- **Next checkpoint:** enroll the broker pin from outside the adversary machine, then repeat `KEY_HELD` plus attach denial on a stock host kernel rather than under QEMU. Record link detach on a disposable guest.

Previous revision, kept as history:

### Checkpoint — 2026-11-17, twenty-fifth implementation revision (authenticated index and least-privilege GET)

- **Stage:** implemented cryptographic channel primitives with isolated sandbox tests; NOT integrated into production RPC. The **current branch refuses production arming** with `owner-channel-required`. The historical Debian 6.1 guest `KEY_HELD` and root-attach denial (T-025) were from an earlier revision and do not validate today's production build. Ubuntu/Debian stock host validation remains outstanding.
- **Completed:**
  - Platform gate, measurement unlock, red-team scrape, inward seccomp, production fail-closed arm, Firecracker launcher refusal (T-001–T-011).
  - Seal loader (T-022, T-023) and the combined secret-page holder (T-024).
  - The BPF LSM capability check used to load a two-instruction program with no hook id. That load cannot succeed on a kernel that has BPF LSM. `arcum_seal_probe` now loads `mov r0,0; exit` against `bpf_lsm_ptrace_access_check` and closes it without linking. On this host the check is still `ENOENT` (no BTF).
  - Landlock allows the directory of the broker binary so the per-request image hash can be read. Without that, the first client call halted a healthy broker.
  - Production broker in the guest (T-025). Upstream Firecracker and jailer 1.12.1 were on `PATH` (the gate checks presence, not a running microVM). KVM modules `irqbypass`, `kvm`, and `kvm-intel` loaded. The daemon logged the seal, Landlock, and `seal=sealed`, then unlock printed `OK state=KEY_HELD`.
  - **New branch implementation (T-028–T-031):** `src/seal.c` now creates both policy maps with `BPF_F_RDONLY_PROG` and freezes and verifies each map before completing `arcum_seal_arm()`. Included compiled standalone regression sources (`tests/bpf-map-freeze.c`, `tests/bpf-mutator-regression.c`) in `make` and `tests/run-tests.sh`, and recorded sandbox kernel evidence. The original LSM guest runtime has not yet been rerun with this revision.
- **Outstanding:**
  - Rerun the changed `src/seal.c` production code in a stock Ubuntu/Debian BPF-LSM-capable environment and repeat T-025. No new live-broker PASS is claimed.
  - Test BPF link detach, bpffs pin replacement/unpin, map by-ID access, and AppArmor policy changes from post-arm root. Host kernel compromise remains out of scope.
  - This host (kernel `6.12.8+`, `CONFIG_SECURITY` off) still has no BPF LSM. `production_capable` is false. T-021 still applies here.
  - The guest broker was not inside a Firecracker jailer. The gate does not require that. Same-kernel root on the outer host can still read guest RAM.
  - No `GET` under the seal, so XMM was not sampled. The injected `write` was not executed because attach returned `EPERM`.
  - AppArmor's directory existed. The daemon log does not say a profile was loaded. The deny is the BPF hook.
  - `bpftool` detach and kernel `force_sig` were not tested.
  - Stock Ubuntu 22.04, Ubuntu 24.04, and Debian 12 as this machine's own kernel.
- **Decisions and rationale:**
  - Do not mark this host production-capable. The guest result does not change the host gate.
  - Do not treat "firecracker is on PATH" as a running jail. T-025 records the binaries that satisfied the check and that no microVM was started.
  - A seccomp check on `instruction_pointer` still would not stop T-021 where attach works.
  - The watcher is not a substitute for an LSM. Hardware confidential computing stays out of scope.
- **Risks and residuals:** On this host, root who single-steps `GET` still sees a DEK half in XMM (T-020) and can `write` the secret page (T-021). Nested guest RAM is visible to host root. `bpftool` can still be tried against the guest seal; that was not done. While a secret fd is open, `pidfd_getfd` reads it (T-014, T-024).
- **2026-11-17 audit tooling extension (branch):** Added `scripts/audit-root-boundary.py`, a read-only root-side JSON collector for proc maps/environ, invalid-address process_vm_readv, and signal-zero. Sandbox prototype on Linux 6.18.57 against unprotected sleep showed proc readable, signal-zero permitted, process_vm_readv ENOSYS; NOT RUN against Arcum broker. This does not validate production protection. Next: run against stock host and sealed broker, then controlled BPF detach experiments. Residual: no BPF/AppArmor teardown coverage; preserve existing gate and seal. See T-026.
- **2026-11-17 BPF pin inventory extension (branch):** Added `scripts/inventory-bpf-seal.py` for read-only inspection of the `sealed` and `pids` pins. This is inventory, not BPF self-protection. The current sandbox has no `/sys/fs/bpf/arcum` and no `bpftool`; controlled map-update and detach tests remain BLOCKED here. Next: run against the T-025 guest or a stock distro host with a live seal; capture bpftool/map/link IDs, then test adversarial update and detach in a disposable guest. Existing production claims unchanged.
- **2026-11-17 map-integrity decision:** T-029 proved that `BPF_MAP_FREEZE` alone is bypassable by privileged BPF program-side writes. T-030 demonstrated that `BPF_F_RDONLY_PROG` blocks this class of program write while freeze stops syscall writes. Both are required; neither prevents removal of the attached BPF LSM links. Branch implementation is pending a broker-level regression on a capable host.
- **2026-11-17 CI validation attempt:** The new Ubuntu 22.04/24.04 GitHub Actions workflow started run [44153025992](https://github.com/TEST11R/arcum-zero/actions/runs/44153025992), but both jobs immediately reported failure before any runner or step appeared in the GitHub API. No compilation or regression test can be claimed from CI. GitHub job logs returned BlobNotFound. Status is BLOCKED/NOT RUN for build validation, not a C code failure; investigate Actions runner allocation/billing/settings separately.
- **2026-11-17 link lifecycle and AppArmor implementation (branch):** `src/seal_try.c` now contains an explicitly opted-in disposable guest test for the harness's own BPF ptrace link. It derives the ID from its own link FD and asks a separate root child that has closed inherited BPF FDs to obtain the link by ID and attempt detach; it rechecks ptrace. The test is gated to PID 1 and kernel command line `arcum.link_detach_test=1`. `src/guest_boot.c` now reads and reports the actual broker AppArmor profile. The production `src/broker.c` now fails closed unless AppArmor profile load and apply succeed, while `src/apparmor.c` verifies `/proc/self/attr/current` is enforcing. Prior T-025 did not prove AppArmor enforcement.
- **Test evidence / limits:** A standalone clone of the forked link-ID attack compiled with `gcc -Wall -Wextra -Werror -std=c11 -O2` on this container and the child reported `BPF_LINK_GET_FD_BY_ID=EPERM` for an invalid ID. BPF link enumeration returned EPERM. `/dev/kvm` and BTF are absent. The newly integrated `src/seal_try.c` and revised production broker have NOT been compiled/run as a complete checkout here; BPF-LSM-capable guest attack and AppArmor enforcement remain NOT RUN. See T-033 and T-034.
- **Next milestone priority:** Run the modified T-024/T-025 guest with an actual AppArmor parser/profile, capture the new `apparmor_enforce` result, and run `arcum.link_detach_test=1` in a disposable guest. If post-arm root regains ptrace after link detach, record FAIL and do not assert a protected-root boundary. Independently run the full test suite on stock Ubuntu 22.04/24.04 and Debian 12 kernels.
- **2026-11-17 critical newly identified boundary (T-035):** `src/broker.c` previously offered plaintext `GET` and mutating `PUT` to arbitrary connected clients once an owner `UNLOCK` completed; a post-arming host root can access the mode-0600 Unix socket. `SESSION` also exposes its ephemeral public key and measurement without authenticating the broker to the owner, making substitution of a session key a credible root-MITM avenue. The owner signature authorizes unlock but is not a pinned-key broker channel. As an immediate **fail-closed implementation**, production RPC `GET`/`PUT`/`UNLOCK` are rejected and production `arm` and `daemon` refuse with `owner-channel-required` whenever required kernel primitives otherwise pass. `arcum_production_owner_channel_ready()` is deliberately false. This means **production is currently NOT OPERATIONAL**. `lab` continues to support prior RPC, explicitly insecure against post-arm root. No crypto identity/channel is claimed implemented.
- **2026-11-17 actual tests (T-035–T-036):** An isolated C build of the RPC policy and its regression logic on Linux 6.18.57 compiled with `gcc -Wall -Wextra -Werror -O2 -std=c11` and exited 0: production rejects GET/PUT/UNLOCK, lab accepts, invalid/null profiles fail closed, and the readiness gate remains false. The full broker was NOT compiled/run here. An exact copy of the AppArmor profile parsed offline with `apparmor_parser 4.1.0 -Q -K` (exit 0), but kernel enforcement remains NOT RUN. The unsafe securityfs raw-text fallback was removed because `.load` expects compiled AppArmor policy, not its plaintext source. Evidence: `tryouts/2026-11-17/host-rpc-and-apparmor-regression.log`.
- **2026-11-17 implemented authenticated-channel foundation (T-037):** Added `src/owner_channel.c` with a domain-separated, role-labeled canonical broker hello transcript binding a pre-pinned Ed25519 identity pubkey, expected measurement, owner challenge, and ephemeral X25519 session key. Strict lowercase fixed-length hexadecimal validation prevents ambiguous field representations; out-of-range and null inputs fail closed. Added `tests/owner-channel-test.c` to the Makefile and test runner. An isolated C implementation/test compiled with `gcc -Wall -Wextra -Werror -O2 -std=c11` and exited 0 for determinism, challenge substitution, invalid/uppercase input and truncation checks. This is **only canonicalization**, not signature verification or authenticated transport; no production unlock is enabled. See T-037 and `tryouts/2026-11-17/host-channel-transcript-test.log`.
- **2026-11-17 current engineering work (T-038–T-041):** Added `src/owner_channel.c` Ed25519 signing and pinned-identity verification; `src/owner_auth.c` binds the owner's Ed25519 authorization to the owner's existing volume identity, pinned broker identity, expected measurement, owner challenge and BOTH X25519 ephemeral public keys; and `src/channel_frame.c` derives independent directional AEAD keys from X25519 shared secret + transcript hash, uses authenticated binary frame headers and 64-bit per-direction counters, denies replay/out-of-order/reflection, and zeroizes failed decrypt output. Added tests `owner-channel-test.c`, `owner-auth-test.c`, `channel-frame-test.c`, `handshake-simulation.c` to Makefile/test runner. **Actual isolated OpenSSL 3.5.5 sandbox experiments:** signed broker proof PASS; owner signature tamper cases PASS; AEAD encrypt/decrypt/tamper/replay PASS; 54 single-byte mutations all denied; zero-length frame authenticated; UBSan produced no diagnostics; simulated Ed25519+X25519+AEAD exchange PASS. These used source-equivalent replicas and OpenSSL EVP shims, **NOT** a full repository build or a live broker. Evidence: `tryouts/2026-11-17/isolated-owner-channel-crypto-tests.log`.
- **Remaining security boundaries / rationale:** Production stays disabled. Neither provisioning/pinning the broker identity before hostile root, nor storing the broker private key safely after arming, nor an authenticated real socket handshake, nor encrypted broker RPC handling, nor BPF link-detach prevention is implemented. Keep lab's legacy plaintext interface explicitly nonsecure. No TPM, SEV-SNP, TDX or hardware trust roots introduced. Avoid nonce reuse: never duplicate a live channel state and require fresh ephemeral ECDH keys for every new session.
- **2026-11-17 defense-in-depth correction (T-042):** Production RPC now defaults to deny **ALL legacy commands** (`GET`, `PUT`, `UNLOCK`, `SESSION`, `STATUS`, `MEASURE`, `ZERO`, unknown verbs), not just the old plaintext/object-changing blacklist. In particular the legacy `SESSION` allocates an ephemeral private key and unauthenticated `ZERO` can terminate the broker; neither belongs to a new authenticated protocol. `src/rpc_policy.c` implements allow-only-lab, `tests/rpc-policy-test.c` checks it, and the existing handler guard still checks before every command. A local standalone C regression compiled with `-Wall -Wextra -Werror -O2 -std=c11` and printed `PASS strict production RPC default deny (8 verbs), lab preserved`. The actual full broker/socket integration is still NOT RUN. Evidence: `tryouts/2026-11-17/strict-production-rpc-policy.log`.
- **2026-11-17 test execution split (T-043):** Added `make test-portable` to build/run the actual repository's RPC policy, signed broker hello, signed owner authorization, AES-GCM frame and combined handshake simulation tests without requiring CAP_BPF, KVM or root. Updated `.github/workflows/bpf-regression.yml` on Ubuntu 22.04/24.04 to invoke this target and upload `portable-tests.log`. This is **implemented but NOT RUN as a whole repository target** in the current environment; the local isolated C replicas were tested in T-038–T-042. Existing GitHub Actions runner allocation issue (T-032) remains unresolved; no successful CI job is claimed.
- **2026-11-17 real stream-transport primitive (T-044):** Added `src/channel_socket.c` for bounded binary AES-GCM frame delivery over Linux AF_UNIX SOCK_STREAM. Exact reads and writes cope with partial transfers and EINTR; body length bounded before allocation; truncated and tampered frames fail, destroy session keys/counters and require the caller to close the socket. Added `tests/channel-socket-test.c` to `make`, `make test-portable`, and `make test`. **Actually tested** equivalent C code using real AF_UNIX socketpair under Linux 6.18.57 with OpenSSL EVP crypto shims and UBSan: two-way encrypted request/response PASS, authenticated empty frame PASS, split writes PASS, truncated/oversized header rejection PASS, corrupted GCM tag rejection PASS; no UBSan diagnostics. This is NOT an authenticated live broker connection: the module is uncalled in production and `owner-channel-required` still blocks arming. See T-044 and `tryouts/2026-11-17/isolated-af-unix-channel-transport.log`.
- **2026-11-17 genuine two-process handshake (T-045):** Added `src/secure_handshake.c` and `tests/secure-handshake-test.c`. Fresh owner challenge, separately pinned broker/owner Ed25519 identities, measurement-bound broker hello, owner authorization binding **both** X25519 ephemerals, derived directional AEAD keys, encrypted BROKER-READY / OWNER-READY and final BROKER-ACCEPT key confirmation precede encrypted application frames. Tested real AF_UNIX socketpair over fork on Linux 6.18.57 with standalone source-equivalent modules and OpenSSL EVP shims: encrypted request/response PASS; wrong broker pin/owner pin/measurement rejected. Source hash of committed handshake code matches locally compiled code. The actual production broker is still **not connected** to this module. Evidence T-045, `tryouts/2026-11-17/forked-secure-handshake-test.log`.
- **2026-11-17 protected ephemeral broker identity (T-046):** Added `src/broker_identity.c` and `tests/broker-identity-test.c`. Pre-arm broker generates Ed25519 key, copies private 32-byte seed to `memfd_secret` mapping, **closes file descriptor**, zeros temporary key, disables process core dumps and makes itself non-dumpable, keeps public pin and only signs from mapped private seed. In Linux 6.18.57 sandbox `memfd_secret` was available, FD count did not increase, signature and tamper checks PASS, destroy wiped/unmapped identity, UBSan clean. This does NOT make an unsealed broker root-proof. Source Git blob matched locally compiled code. Evidence T-046.
- **2026-11-17 trusted pre-arming enrollment test (T-047):** Two separate processes generate their keys **after fork** (neither inherits other party's identity seed). Broker private key is in secretmem; only public identities are exchanged over pre-root trusted pipes; then an independent AF_UNIX socket carries the signed X25519/Ed25519 handshake and encrypted HELLO / READY! messages. Source-equivalent Linux sandbox test PASS under UBSan. Trusted pipes model the out-of-band enrollment requirement; **production identity/pin transfer, safe reboot persistence and same-process arm are still NOT IMPLEMENTED**.
- **2026-11-17 active relay adversarial test (T-048):** Third-party process relayed handshake over independent AF_UNIX pairs, flipping the broker ephemeral, owner challenge, or owner authorization signature. In each case the owner and broker refused to complete; standalone OpenSSL-backed UBSan test PASS. This does not establish resistance to post-arm root modifying kernel policy/reading memory. Evidence `tryouts/2026-11-17/identity-enrollment-and-relay-evidence.log`.
- **2026-11-17 CI runner blocker investigation (T-049):** Latest draft-PR Ubuntu 22.04 and 24.04 GitHub Actions jobs (e.g. run [44170435796](https://github.com/TEST11R/arcum-zero/actions/runs/44170435796)) still complete failure in ~3 s with `runner_id=0`, empty `runner_name`, and `steps=[]`. No checkout/build executed. Root cause is not exposed by available job metadata; do not call this a compiler regression. Changed the workflow to trigger draft PR checks only on `ready_for_review` or `reopened`, plus `workflow_dispatch` and `push` on `main`, to avoid repeated unusable draft runs. This does **not resolve** runner allocation; manual and main jobs still depend on Actions availability. Full repo compilation remains NOT RUN here.
- **2026-11-17 actual executable integration staged (T-050):** `src/broker.c` when compiled with `ARCUM_TEST_HOOKS` now has a strictly LAB-only `--auth-test` switch, creates ephemeral broker identity inside `memfd_secret` before sandboxing, emits only a *public* enrollment pin at `RT/broker-auth-pin.hex`, and recognizes signed binary AF_UNIX handshakes on the existing socket. The test authenticated handler uses the volume-header owner Ed25519 pubkey and locally measured expected hash, accepts **STATUS only**, and encrypts its test-only response. `src/owner.c` now exposes `auth-status --broker-pin HEX --expect MEASUREMENT --owner DIR --runtime RT` via `src/owner_auth_client.c`. Updated Makefile and full `tests/run-tests.sh` to build both actual binaries and test valid pin, fake broker pin, wrong measurement, and a healthy retry. This is IMPLEMENTED but the whole broker+owner test is **NOT RUN** in this sandbox. The test pin file and legacy lab measurement are explicitly *not* trustworthy after hostile root access. Production binary does not activate this lab-only handler or key release.
- **2026-11-17 real socket owner-side isolated test (T-051):** Compiled `owner_auth_client.c` source-equivalent logic with actual AF_UNIX pathname listener, forked test broker, disposable owner Ed25519 key files, OpenSSL EVP shims and GCC UBSan. Correct pin returned encrypted `OK profile=lab authenticated=test-only`; substituted pin refused; output `PASS owner CLI auth-status with genuine and substituted broker pin`, exit 0 and no UBSan diagnostics. The repo `tests/owner-auth-cli-test.c` also tests wrong expected measurement. This is **not** full-binary or actual protected host-root validation. Evidence: `tryouts/2026-11-17/lab-broker-owner-auth-integration.log`.
- **2026-11-17 fail-closed lab protocol dispatch (T-052):** Reviewed the newly wired `arcum-broker-test --auth-test` and found that non-binary requests still reached the old plaintext lab command handler. Replaced that fallback with an unconditional connection close unless a valid binary handshake is attempted (actual magic/signatures verified by handshake), added three-second SO_RCVTIMEO/SO_SNDTIMEO on the test accept socket, and moved the publicly visible test measurement to `RT/broker-auth-measurement.hex` during trusted pre-arm enrollment. `tests/run-tests.sh` now checks plaintext STATUS and SESSION refusal before encrypted STATUS. Wipes ephemeral signing seed on orderly daemon loop exit. **Integrated broker binary is NOT RUN** in this environment. This is lab-only risk reduction, not permission to arm production.
- **2026-11-17 exact GitHub owner source+test validation (T-053):** The owner client now sets five-second socket I/O timeouts and requires the exact authenticated response `OK profile=lab authenticated=test-only measurement=<expected 64 hex>` instead of trusting any AEAD-protected `OK` string. The test includes valid reply, forged broker pin, wrong requested measurement, validly encrypted malformed reply and validly encrypted wrong-measurement reply. Retrieved the EXACT committed `src/owner_auth_client.c` and `tests/owner-auth-cli-test.c` in the sandbox and verified Git blob SHA `7bc6a5baa225ad2f1a06db29b49df030987769d8` and `13f52aa5d3e47b84e29929f057c22cce30a446d4`. Both compiled with `-Wall -Wextra -Werror -fsanitize=undefined` and source-equivalent OpenSSL EVP/IO support modules and passed all five modes, exit 0 without UBSan diagnostics. **Not** a full-repository-linked build or protected production broker test. Evidence `tryouts/2026-11-17/downgrade-and-owner-exact-source.log`.
- **2026-11-17 standalone real-binary regression target (T-054):** Added `tests/run-auth-lab.sh` plus `make test-auth-lab` to build actual `arcum-broker`, `arcum-broker-test`, and `arcum-owner` on a supported host and run a disposable signed/encrypted STATUS integration test independently from privileged BPF/KVM red-team tests. The script tests normal status, plaintext STATUS/SESSION downgrade refusal, fake broker identity pin, wrong measurement, and success after those attacks. It cleans up its daemon/volume and captures logs on failure. GitHub Actions Ubuntu 22.04/24.04 workflow now runs this target when invoked, distinguishing PASS, FAIL and secretmem BLOCKED (exit 77 for recognized kernel feature errors only). **Actually tested here:** fetched the exact script from GitHub, verified its Git blob SHA `a4c658b0864adfcda31c6dfc542198eb0bbaed49`, ran `bash -n` successfully (exit 0). **NOT RUN:** actual `make test-auth-lab`, real broker-owner binaries or CI (existing runner allocation blocker persists). Evidence `tryouts/2026-11-17/real-binary-auth-lab-runner.log`.
- **2026-11-17 policy-file Landlock correctness and volume rights (T-055):** Inspection of actual broker code found a missing allowance: `guard_inputs()` re-hashes `g_policy` on every request, but the previous Landlock rules could deny reading the policy manifest outside allowed runtime/executable directories. It also granted READ/WRITE to the entire encrypted volume parent (often `/tmp`), an unnecessary object-authority expansion. Updated `arcum_landlock_restrict(runtime, volume, policy)` to grant exact regular manifest inode READ only and exact regular encrypted volume inode READ/WRITE/TRUNCATE as ABI permits, with fail-closed missing/symlink/nonregular checks and updated both broker call sites. Added `tests/landlock-path-test.c` (disposable child process, policy read allowed/write denied, volume read/write allowed, siblings denied) to `make` and `make test`. A standalone kernel probe compiled with `gcc -Wall -Wextra -Werror -O2 -std=c11`, but `landlock_create_ruleset(...VERSION)` returned **ENOSYS (errno 38)** on this sandbox. Thus kernel enforcement is **BLOCKED**, and the new broker path is NOT RUN.
- **2026-11-17 additive Landlock overlap prevention (T-056):** Existing broad runtime write rules would override exact policy/volume grants for any file located inside runtime. Added the kernel-independent `arcum_landlock_layout_safe()` called before restriction, requiring an existing real runtime dir, distinct regular policy and volume inodes, rejecting final symlinks, hardlink aliases, root `/` as runtime, missing paths and any policy/volume nested in writable runtime. Added `tests/landlock-layout-test.c` to `make test-portable` and full suite. Local standalone **source-equivalent** C build with `-Wall -Wextra -Werror -O2 -fsanitize=undefined` passed **10** valid/negative layout cases without sanitizer diagnostics. The exact repo-linked test target is still **NOT RUN**. Evidence `tryouts/2026-11-17/landlock-exact-inode-policy-test.log` and `landlock-layout-sandbox.log`.
- **Architectural decision:** Narrow volume authority from its entire directory to the exact file. Permit only policy integrity reads. Fail closed rather than pretending exact-object enforcement when runtime overlaps policy/volume; affected existing deployment layouts must move both protected files outside runtime. This is **inward least privilege**, not proof that post-arm external root cannot access data, tear down BPF links or tamper with the host kernel. The owner-authenticated production channel still does not release keys.
- **2026-11-17 encrypted-volume index authentication fix (T-057):** Audited the actual `src/volume.c` index parser and found that the mutable header's `index_ct_len==0` returned `AR_OK`/empty object count **without AES-256-GCM tag verification**, despite `volume_create()` always encrypting an eight-byte empty index. A host storage actor could zero the length field (outside the stable measured prefix), make GET misreport existing objects as NOTFOUND, and potentially cause subsequent PUT to overwrite the index without authenticating the original. Changed `decrypt_index()` to return `AR_INTEGRITY` for any length below 8 or above `ARCUM_INDEX_MAX`, and require `ct_len == 8 + count * REC_SIZE` after successful GCM verification. Added `tests/volume-index-integrity-test.c` (throwaway real volume, owner DEK unwrap, genuine GET/PUT, zero/short/oversize length, forged tag, flipped encrypted index byte, post-repair GET), `make test-volume-integrity`, full-suite and Ubuntu 22.04/24.04 CI steps with explicit secretmem BLOCKED outcome. **Actually tested locally:** source-equivalent encrypted-index parsing with real OpenSSL EVP AES-GCM under GCC 14.2.0 `-Wall -Wextra -Werror -fsanitize=undefined`; valid encrypted empty index accepted; length 0/7/3073 and forged tag rejected, exit 0 with no UBSan diagnostics. **Not run:** complete repository-linked storage test, whole broker and CI. Evidence `tryouts/2026-11-17/index-length-authentication-bypass.log`.
- **Remaining encrypted-storage risk:** This correction detects unkeyed header-length edits, index tag/ciphertext tamper and malformed counts; it does **not** prevent a privileged host from rolling back the *entire old valid encrypted index and object ciphertext*. AES-GCM proves integrity under the key, not data freshness. A future software-only trust-inversion design may require an independently pinned, remotely stored owner-side digest/monotonic checkpoint; no rollback resistance is currently claimed.
- **2026-11-17 read-only volume GET least-privilege change (T-058):** `volume_get()` previously invoked `load_for_update()` and opened a volume using `O_RDWR`, unnecessarily requiring write permission for a read. Added checked `load_header_for_access()` shared loader and explicit `load_for_read()` using `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, reserving `O_RDWR` for `load_for_update()` and PUT. Extended `tests/volume-index-integrity-test.c` to chmod the disposable volume 0400 and verify GET succeeds while PUT fails under non-root execution; under effective UID 0 the DAC check explicitly prints SKIP because root may have mode-bit bypass privileges. **Actually tested:** source-equivalent Linux file-access test forked a UID/GID 65534 child; O_RDONLY succeeded on a mode-0444 regular file, O_RDWR was denied and symlink open under O_NOFOLLOW was rejected; GCC `-Wall -Wextra -Werror -fsanitize=undefined`, exit 0 with no UBSan diagnostics. Complete repository-linked GET/PUT test is NOT RUN. Evidence `tryouts/2026-11-17/volume-read-only-least-privilege.log`.
- **Remaining blocker:** `arcum_production_owner_channel_ready()` remains false. No complete production broker/owner command path using these modules, no trusted real-world owner pin/enrollment phase, no safe post-arm broker identity private-key lifetime demonstrated on an enforcing BPF-LSM stock VPS, and no BPF link-detach resistance. Therefore **production key release is DISABLED**. Do not label test-case readiness messages as a sealed production claim.
- **Next milestone after isolated simulations:** Implement pre-arm trusted broker identity pinning, owner- and broker-verified handshake over actual IPC, bind ECDH keys to the full canonical authorized transcript, decrypt commands only after client authentication, encrypt all replies, and replay-test a running broker. Then rerun BPF root-detach, AppArmor enforcement, and fail-closed tests on stock supported kernels.
- **Next engineering milestone:** Implement and test a software-only, *pre-pinned* broker identity and challenge-signed ephemeral session transcript, then AEAD-encrypted, authenticated requests and replies with replay defense; only after that may production arming be re-enabled. Continue T-033 root BPF link-detach experiments and full stock-kernel regression. The owner can never trust a broker identity key received for the first time over a host-root-controlled channel after arming.
- **Next checkpoint:** The same production `KEY_HELD` deny on a stock host kernel, not under QEMU. Then attempt `bpftool` detach and record it. `stack` or `heap` during `GET` is still a failure wherever a tracer can single-step.

## Tryouts (Tested Methods and Results)

Original T-001–T-022 baseline (unless otherwise stated): Debian 12 (bookworm) userspace, kernel `6.12.8+` `#1 SMP` x86_64, `/dev/kvm` present, KVM API 12, nested VMX (`hypervisor` flag set). uid 0. `securityfs` mount and `bpffs` mount return `EPERM`. `apt-get update` fails with `setgroups (Operation not permitted)`. Not a stock cloud image. Do not generalize.

### T-075 — Remote owner signed object GET/PUT without moving private keys to the VPS (2026-11-18)

- **Target:** Owner-side launcher for existing T-071 authenticated `arcum-owner auth-put/auth-get`; remote worker is an untrusted VPS, not a place to store signing keys or plaintext. Local Linux 6.18.57 lacks KVM and an independent broker host.
- **Threat:** Prior T-071 commands could run locally, but remote deployment required manually configuring socket forwarding and retaining independent enrollment. SSH authorization does not substitute for Arcum's pinned broker Ed25519 identity and expected measurement.
- **Method:** New `scripts/owner-remote-object.sh` establishes a private temporary SSH Unix-socket forward with strict host-key checking, only after validating owner-local private Ed25519 key mode, pre-enrolled pin/measurement, safe host/socket, object name, and local PUT input or new GET output. The owner binary runs locally and signs the already-authenticated session. No owner key or plaintext filename is supplied in SSH argv. `tests/owner-remote-object-test.sh` simulates SSH listener using Python AF_UNIX plus a local owner CLI stub; checks args and early rejects. Original `scripts/owner-remote-unlock.sh` is unchanged. Added simulation to Makefile portable and full tests.
- **Expected:** Local owner fields/key paths never appear as remote SSH arguments, correct auth-put/get selection, valid private-enrollment parameters, and failure before SSH for malformed pin, insecure key file, existing output and option-injecting host.
- **Observed:** Local exact script blob `725f131ef875a594b8370073ded3206483ddeeb3` and test `97e7ec9c08f2d72059d2f9aed4c23ffef9b7e588` match GitHub. `bash -n` passed both; `timeout 20 bash tests/owner-remote-object-test.sh` printed `PASS owner remote object launcher: local key custody, signed command selection and input failure guards`, exit 0. The SSH and owner processes were **stubs**, and a simulated socket carried no production signed traffic.
- **Verdict:** PASS exact local launch, input guards, key custody argument placement. IMPLEMENTED remote signed object workflow, but **NOT RUN** actual SSH forwarding to a separate VPS, real signed/AEAD GET/PUT, trusted enrollment or provider-root challenge.
- **Residual:** Malicious host can deny socket traffic, present other content, inspect nested guest RAM, and roll back a volume. Signed pin/measurement handshake must reject substitution. Remote host cannot be considered sealed from this simulation.
- **Evidence:** `scripts/owner-remote-object.sh`, `tests/owner-remote-object-test.sh`, `tryouts/2026-11-18/remote-object-t075-evidence.log`.

### T-074 — Owner-side authenticated GET output, exact module and fsync-failure regressions (2026-11-18)

- **Target:** Production owner-side file writer. Previous implementation was static in `src/owner.c`, tested locally only with a source-equivalent extracted function, and synced file data but not the newly created parent-directory entry.
- **Method:** Extract to `src/owner_file.c/.h` with `arcum_owner_write_new_object()`; require new-only `O_EXCL|O_NOFOLLOW`, private `0600`, all bytes written, file fsync, checked close, and fsync of the containing directory before successful return. Refuse existing/symlink destinations. `src/owner.c` calls module; Makefile links it into real owner and two direct portable/full regressions. `tests/owner-object-file-test.c` tests exact binary/private/no-clobber cases. New `tests/owner-file-fsync-test.c` uses `-Wl,--wrap=fsync` to inject data and directory EIO.
- **Expected:** No false successful owner output on partial/failed file or directory persistence; no overwritten existing file; explicit private mode.
- **Observed:** Exact production source/header/test Git blobs `18c813da9120cccd4ab5518cf069eb4a8bdf89de`, `cd8db233e69d41f2e07d9e6da17d27a3ceff9550`, `92a21af381355a060d022b4c16bdfce80097223c`, `73649af30ddbe5f2c7af5fcb6e6b500091c85853` match locally materialized source files. `gcc -D_GNU_SOURCE -Wall -Wextra -Werror -Wpedantic -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc` compiled the real production module with both tests. Output `PASS owner object output: O_EXCL no-clobber, symlink refusal, binary and private mode`, and `PASS owner output durability: file fsync and directory fsync failure injection`. Both exit 0 as root and unprivileged UID 65534, no sanitizer diagnostics.
- **Verdict:** PASS exact production module and exact two portable tests; IMPLEMENTED full owner link, but NOT RUN complete owner CLI, authenticated guest GET, power-loss test or provider-root adversary.
- **Residual:** Assumes an owner-controlled containing directory; it does not harden against privileged root on the owner machine, all filesystem power-loss behavior or authenticated broker integrity. Evidence `tryouts/2026-11-18/link-t073-and-owner-output-t074-evidence.log`.

### T-073 — BPF link attack pre-seal negative control and honest verdict classification (2026-11-18)

- **Target:** T-072 disposable guest BPF LSM root-link-detach probe, and T-071 sealed-guest result verification. No real nested KVM guest for this cycle.
- **Threat:** If ptrace is blocked *before* Arcum's BPF LSM is loaded, the previous T-072 initial attach denial can be a Yama/AppArmor/capability false positive. BPF command EACCES may indicate a missing capability, not robust link protection. Wrong-pin tests that return 127 (failed exec) or signal exits must not be treated as PIN rejection.
- **Method:** Require root to successfully attach/detach its own protected-test child before creating Arcum's links; otherwise mark `BLOCKED_PREEXISTING_PTRACE_DENIAL`. Add `scripts/verify-link-t073.py` where real detached-link results are EXPOSED/FAIL and denied/unsupported/no guest evidence are BLOCKED, never security PASS. Test parser against synthetic exposed/ambiguous/malformed/duplicate outputs. Tighten `scripts/verify-guest-t071.py` to allow only numeric exit codes 1 through 125 for wrong-pin rejection, excluding 127 and signaled status.
- **Observed:** Exact BPF test Git blob `1d3f345d9f8c2f83def24de426e1db54006b5866` verified with `git hash-object`, strict GCC `-D_GNU_SOURCE -Wall -Wextra -Werror -Wpedantic` syntax PASS and static test-stub link PASS; ordinary-host guard `--disposable-pid1` returned 77 BLOCKED with no BPF operation. Exact Python evaluator/regression Git blobs `af9e5ac3a13b5ecd1eaf9ff6118696bf507c0332`/`c775250d3a1a15d5eee65ba6735dee6b929ac20c` passed source-verified tests `PASS T-073 link evaluator: EXPOSED failures and missing/BLOCKED controls`. Exact hardened T-071 verifier/regression hashes `b0d6a8f8fb807e3f4849fe7c27527db1844adf32`/`29f70d43a3e467064018be21134cc0c151b4023c` passed tests of 127, signal and Boolean false positives.
- **Verdict:** PASS source compilation, classifier regression, and ordinary-host fail-closed guard. NOT RUN actual link-detach guest, privileged root BPF bypass attempt or production broker. A denied or unsupported BPF operation remains BLOCKED/INCONCLUSIVE, **not PASS**.
- **Evidence:** `tests/guest-bpf-link-detach.c`, `scripts/verify-link-t073.py`, `tests/verify-link-t073-test.py`, `tryouts/2026-11-18/link-t073-and-owner-output-t074-evidence.log`.

### T-072 — Disposable guest root BPF LSM link detachment negative control (2026-11-18)

- **Target:** New standalone `tests/guest-bpf-link-detach.c`, not the real broker process. Linux 6.18.57 local compilation (no /dev/kvm) and a future separate disposable Debian 6.1 QEMU guest with BPF LSM and root capabilities.
- **Threat:** A privileged root actor can potentially obtain the kernel-assigned ID of an active BPF LSM link and issue `BPF_LINK_GET_FD_BY_ID` / `BPF_LINK_DETACH` independently of `BPF_MAP_FREEZE` and `BPF_F_RDONLY_PROG`. Frozen map state does not establish that its program stays attached. Success of root ptrace after link detachment would defeat the Arcum in-guest outward seal.
- **Method:** Build test-only C executable statically with real `src/seal.c` and `src/util.c`. Execution requires all three: root, PID 1, and an explicit kernel boot marker `arcum.link_detach_disposable=1`, plus `--disposable-pid1` CLI opt-in. Create ONLY an isolated test ptrace/kill BPF LSM pair, protect a forked child, freeze maps, record initial ptrace denial, retrieve the exact self-created ptrace link ID via `ARCUM_LINK_TESTING` accessor, try link-fd-by-id/detach and repeat ptrace. Emit `LINK_RESULT`; never attack a production broker link. **EXPOSED** is failure, **BLOCKED/ambiguous** is not PASS.
- **Expected:** Evidence of whether this exact Linux guest permits root to detach a frozen-test LSM link and recover ptrace; no security success unless a real negative result with sufficient privileges and valid test preconditions.
- **Observed:** Exact committed C test `2da5c454eb7286c1d6b7ed9ca283ba9704a4b4dc` verified by local `git hash-object`. Strict `gcc -D_GNU_SOURCE -Wall -Wextra -Werror -Wpedantic -std=c11 -fsyntax-only` PASS; static link PASS with deliberate Arcum seal function STUBS. Ordinary-host run `./guest-link-preflight-static --disposable-pid1` printed `BLOCKED: run only as PID 1 in an isolated disposable guest`, exit 77. No actual link load, detach or ptrace attack ran locally.
- **Verdict:** PASS source compile + safe refusal, **NOT RUN** real guest BPF LSM detachment. Cannot assert whether guest root or outer host can disable this seal.
- **Limitations/cure:** A QEMU nested guest is still readable by its outer host; root BPF link management must be measured independently on stock kernels. The Linux BPF API explicitly documents both commands: https://docs.kernel.org/userspace-api/ebpf/syscall.html. Provide disposable guest, collect complete `LINK_RESULT`, and classify EXPOSED as security failure.
- **Evidence:** `tests/guest-bpf-link-detach.c`, `Makefile`, `tryouts/2026-11-18/bpf-link-detach-t072-preflight.log`.

### T-071 — Signed owner object PUT/GET and sealed guest roundtrip harness (2026-11-18)

- **Target:** Production `arcum-owner` and existing T-070 `src/guest_boot.c` Debian 6.1 QEMU test, based on main `0db017a`. Local kernel 6.18.57 has no /dev/kvm, so owner parser/output and evidence-verifier tests were run separately.
- **Threat/expected:** T-070 proved an authenticated KEY_HELD but never actually accessed object plaintext under a sealed broker. The test must verify real signed object PUT/GET, exact binary byte equality after decrypt, local private output permissions, and an invalid broker pin refusing GET without creating a file. Malformed AEAD replies must never be accepted as object or successful PUT.
- **Method:** Add `arcum-owner auth-put --input` and `auth-get --out` using pinned broker Ed25519 identity and expected measurement, never taking the broker identity from the untrusted socket. Add pure length-delimited `src/owner_object_reply.c` to require exact `OK\\n` PUT receipt and strict lowerhex `OK pt=<hex>\\n` GET within 256-KiB one-frame limit; use O_CREAT|O_EXCL|O_NOFOLLOW 0600/fsync for a new output. Add portable parser/file regressions. Extend `guest_boot.c` to PUT/GET 11 known binary bytes after sealed KEY_HELD, compare output and attempt wrong-pin GET; emit separate `OBJECT_RESULT`. Implement fail-closed verifier that requires original T-070 `RESULT` and new object result. Add Python synthetic negative tests, integrate portable/full Makefile targets.
- **Observed:** Exact parser source blob `91b3cc515898e9b29a0f318eb3a23191c2fc5d96`, exact parser test `05cc5c3ddf2c958c0d7b0211f99ab02d461a530d`: strict `gcc -D_GNU_SOURCE -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined`, PASS `strict owner object GET/PUT replies: canonical, binary, max frame and negative controls`. Exact output-file regression `a42ccb869ac303d210b05f453c00af5483db8971` passed against an extracted source-equivalent `owner_write_new_object`; full owner.c linked binary NOT RUN. Exact Python verifier `f45c58dd20c304d123388b7436142ba423c6c883` and regression `6d30de0c285b9c951aee4b4fc50b27c5f6a988cb`: PASS synthetic valid/invalid, missing logs -> 77 BLOCKED; these are verifier tests only, not real guest outputs.
- **Verdict:** PASS portable parser and verifier with exact committed sources; PASS file writer source-equivalent regression. **NOT RUN** actual production signed GET/PUT, completed full owner binary, sealed Debian guest T-071, external owner private-key custody, malicious host-root memory trace or Firecracker.
- **Residual:** Sealed in a nested guest is not provider-host confidentiality. Signed GET still handles plaintext inside the broker, and a live kernel root may regain ptrace by detaching the BPF link. Complete valid ciphertext rollback requires an independently trusted freshness record.
- **Evidence:** `src/owner.c`, `src/owner_object_reply.c`, `src/guest_boot.c`, `tests/owner-object-reply-test.c`, `tests/owner-object-file-test.c`, `scripts/verify-guest-t071.py`, `tryouts/2026-11-18/guest-t071-object-evidence.log`.

### T-070 — Production broker after T-060–T-069, Debian 6.1 guest (2026-11-18)

- **ID and date:** T-070, 2026-11-18
- **Target:** QEMU `-machine pc,accel=kvm -cpu host` on this sandbox, Debian `linux-image-6.1.0-50-cloud-amd64`, `secretmem.enable=1`, nested `kvm-intel`. Not this machine's own kernel (`6.12.8+`, no BPF LSM).
- **Threat/action tested:** Does the post-T-059 production broker (strict owner receipts, exact AppArmor label, durable nonce journal, full-frame command buffer) still reach `KEY_HELD` and still deny guest-root ptrace, while refusing plaintext `SESSION` and a zero broker pin?
- **Method:** Same pid-1 harness as T-059 (`src/guest_boot.c`) against the branch tip. Host first ran `make test-portable` and `make test-auth-lab` on the repo-linked binaries (all PASS, including owner-reply, AppArmor label, nonce journal, stream send, volume write, and the lab STATUS fixture).
- **Expected result:** `KEY_HELD`, plaintext `ERR owner-channel-required`, bad pin rejected, attach and `process_vm_readv` denied, broker still alive after `SIGKILL`.
- **Observed result:** First boot: profile loaded, label `arcum-broker (enforce)`, maps frozen, Landlock applied, plaintext refused, bad pin returned 1, then state `HALTED` `key_held=0` and `unlock=1`. Cause: `arcum_nonce_journal_commit` opens the runtime directory to `fsync` it; AppArmor `/run/**` did not allow opening `/run`. Fix: profile rule `/run/ rw`. Second boot RESULT: `state=KEY_HELD profile=production seal=sealed seccomp=denylist key_held=1`, `plain_resp=ERR owner-channel-required`, `badpin=1`, `unlock=0`, `unlock_err=OK state=KEY_HELD`, `apparmor_enforce=true`, `attach=1`, `pvm=1`, `sigkill=13`, `broker_alive=true`. Daemon log included `map state frozen` and `enforcing profile verified`.
- **Verdict:** PASS for this guest after the profile fix. FAIL for the first profile (directory fsync denied, unlock halted). Not a seal of this host.
- **Interpretation:** T-060–T-069 are no longer only source-equivalent. The strict receipt is what the guest owner accepted (`OK state=KEY_HELD` with no extra bytes). `SIGKILL` errno 13 is denial, not delivery. Outer root can still read guest RAM. The owner private key file was on the guest disk. No Firecracker microVM was started. Link detach and a sealed `GET` trace were not run.
- **Residual risk / follow-up:** Stock host kernel; BPF link detach; owner keys not stored on the broker machine; `GET` under the seal.
- **Evidence:** `tryouts/2026-11-18/guest-t070-halt.log`, `tryouts/2026-11-18/guest-t070.log`.

### T-069 — Short Unix-stream lab sends must not truncate large GET responses (2026-11-18)

- **Environment:** Local Linux 6.18.57 x86_64 with GCC 14.2.0, exact committed `src/stream_io.c` and `tests/stream-send-test.c`; no full private checkout, KVM/BPF/AppArmor broker or production owner machine.
- **Threat and expected:** `reply_send()` performed a single `send()` for plaintext lab responses and returned success on any nonnegative count. A short positive write is not a complete stream response. A large lab GET plaintext-hex reply could be truncated even after T-067's GET heap encoding fix. Signed production frames already use a separate send-exact routine and must not be weakened.
- **Method:** Add `arcum_stream_send_all()` for only the legacy lab reply path; loop until all bytes sent with `MSG_NOSIGNAL`, retry `EINTR` and positive partial writes, fail on zero progress and other I/O errors. Introduce `tests/stream-send-test.c` using GNU `-Wl,--wrap=send` to simulate zero, EIO, EINTR, one-byte short sends and binary payloads. Wire actual brokers and tests into Makefile portable/full regression.
- **Observed:** Exact Git blob of `src/stream_io.c` `4a7f2a1c7a07ff8e83d8eb7091231196d6d795da` and of `tests/stream-send-test.c` `0a3c363e8dd61f6a7dd4ac0bfcdf3b5c9ce987b8` matched local `git hash-object`. `gcc -Wall -Wextra -Werror -Wpedantic -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer` with linker wrap produced `PASS lab socket send-all: EIO and zero fail, EINTR and partial writes retry`, exit 0, no sanitizer diagnostics.
- **Verdict:** PASS for exact portable C helper and injected transport test. IMPLEMENTED broker wiring. NOT RUN full linked broker, live large GET socket response, stock kernel, Firecracker or host-root threat test.
- **Cause/cure and residual:** `send` may return a shorter positive count without error. Loop to completion or fail closed. This lab reliability fix neither permits plaintext production RPC nor proves any confidentiality against a privileged root attacker.
- **Evidence:** `src/stream_io.c`, `src/broker.c`, `tests/stream-send-test.c`, `tryouts/2026-11-18/lab-stream-complete-send-evidence.log`.

### T-068 — Reject zero-progress volume writes; fsync ciphertext before index commit (2026-11-18)

- **Environment:** Local Linux 6.18.57 x86_64, GCC 14.2.0, UID 0; complete private checkout, stock Ubuntu/Debian KVM and enabled BPF/AppArmor unavailable for this run.
- **Threat and expected:** `write_full(fd,...)` loops indefinitely if nonempty `write` returns zero. An updated encrypted index may be written without a separate storage persistence barrier for newly appended object ciphertext. Zero-progress writes should fail; ciphertext should be synced before index publication.
- **Method:** Return -1 when `write` returns 0, preserving retry on EINTR and short positive writes. Require pre-index `fsync(fd)` after successful encrypted object append, then keep final header/index fsync. Added `tests/volume-write-progress-test.c` including the actual static `write_full` from `src/volume.c`, with simulated zero/EIO/EINTR/partial writes. Makefile uses `-ffunction-sections -fdata-sections -Wl,--gc-sections` to discard unrelated volume crypto code.
- **Observed:** Exact committed test blob SHA `4271ded36064693b3d3440f60132f25095b227b0` matched the local materialized file. The local run used the test source with a *source-equivalent extracted* corrected `write_full` function, not the complete 16-KB `src/volume.c`. Compiled with `gcc -Wall -Wextra -Werror -Wpedantic -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer`. Output `PASS volume write_full: zero progress denied, EIO denied, EINTR and short writes handled`; exit 0, no ASan/UBSan diagnostics.
- **Verdict:** IMPLEMENTED actual volume code; PASS exact test with source-equivalent extracted helper; NOT RUN complete repo-linked test, real volume durability/powercut, production KVM or host-root attack.
- **Cause/cure:** A zero-byte write does not mean progress, so handle it as failure. Durability ordering now syncs object ciphertext before the authenticated index references it. **Residual:** index is rewritten in place and is not a crash-atomic transaction; a crash mid-header can still corrupt the volume, and a privileged root can replay an old *valid* ciphertext snapshot. Future work requires copy-on-write generations and owner-controlled freshness.
- **Evidence:** `src/volume.c`, `tests/volume-write-progress-test.c`, `Makefile`, `tryouts/2026-11-18/get-reply-and-volume-write-evidence.log`.

### T-067 — Eliminate duplicate plaintext-hex and large GET response stack (2026-11-18)

- **Environment:** Local Linux 6.18.57 x86_64, GCC 14.2.0, UID 0; actual standalone `src/rpc_reply.c` test; no protected production broker or enabled KVM/LSM.
- **Threat and expected:** `handle()` allocated a 700-KB stack response for all commands and temporarily retained two plaintext-hex GET copies. Small STATUS/errors should not allocate 700 KB; GET should make a single bounded heap response and promptly wipe it.
- **Method:** Replace general stack response with 512 bytes, add `arcum_rpc_encode_get_reply()` allocating `8+2*pt_len` with exact LF/NUL, enforce `ARCUM_MAX_PLAIN`, refuse NULL/oversize, and have broker wipe response after encrypted/plain lab send. Add `tests/rpc-reply-test.c` in portable/full regression.
- **Observed:** Exact GitHub source SHA `c2850a99487faa71989c739de88a090f86dffeea` and test SHA `8e2c40c9957a650bbf71cd4737184b4163ce9fa1` matched local `git hash-object`. Built with `gcc -Wall -Wextra -Werror -Wpedantic -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer` against a minimal header with the same production 256-KiB cap. Empty, binary, 131068-byte single-frame, full 262144-byte lab object, invalid pointer and oversized calls passed. Output `PASS GET reply heap encoding: empty, bytes, max lab, single-frame and fail-closed bounds`, exit 0, no ASan/UBSan warnings.
- **Verdict:** PASS exact standalone encoder and test; IMPLEMENTED broker source/Makefile wiring; NOT RUN complete broker GET, tracing/plaintext scrape, real supported stock OS or hostile-root.
- **Cause/cure:** A large all-command stack array and duplicate heap/stack GET hex increased ordinary-memory residency and risk of stack exhaustion. Single bounded allocation and cleansing reduce the exposure window; they do not prevent host-root observation during authorized operation if kernel outward controls are defeated.
- **Evidence:** `src/broker.c`, `src/rpc_reply.c`, `tests/rpc-reply-test.c`, `tryouts/2026-11-18/get-reply-and-volume-write-evidence.log`.

### T-066 — Byte-exact authenticated oversized-GET error response (2026-11-18)

- **Environment:** Linux 6.18.57 x86_64, GCC 14.2.0, local existing `/mnt/data/arcum_cycle` source copies, no full private GitHub checkout or live BPF/AppArmor KVM broker.
- **Problem:** In `src/broker.c` a doubly escaped `ERR response-too-large\\\\n` string emitted ASCII backslash+n, rather than the terminal LF expected by the authenticated text RPC grammar. An owner parser may not recognize the error line correctly.
- **Method:** Export `arcum_rpc_get_oversize_error()` from the same `src/rpc_budget.c` module already compiled into both brokers, return the canonical literal `ERR response-too-large\\n` with exactly one LF, use it in the GET error branch, and test byte length / `strcmp` / final LF in `tests/rpc-budget-test.c`. Recompile the exact C sources using a minimal local header preserving the production `ARCUM_CHANNEL_MAX_PLAIN` and `ARCUM_MAX_PLAIN` constants.
- **Expected:** All frame-size boundary checks still pass; the overflow error has a real newline, not a two-character escape.
- **Observed:** Exact GitHub source blob `047822bede26c23b84ac7f6985fe18974a7dfd70` and test blob `e972a85a8acdb0b4a73b9a81bb6cf65dcd68cfb2` matched the local materialized source. Compiled with `gcc -Wall -Wextra -Werror -Wpedantic -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer`. Output `PASS authenticated GET/PUT single-frame text size budget boundaries`, exit 0, no sanitizer diagnostics.
- **Verdict:** PASS for exact pure budget/error formatter code and test; IMPLEMENTED actual broker call site; NOT RUN complete broker build, real signed/AEAD error frame, or root-adversarial guest run.
- **Residual:** Text GET cannot return objects too large for one channel frame; binary/chunked object RPC and honest encrypted error handling remain required end-to-end.
- **Evidence:** `src/rpc_budget.c`, `src/broker.c`, `tests/rpc-budget-test.c`, `tryouts/2026-11-18/nonce-journal-and-rpc-error-evidence.log`.

### T-065 — Fail-closed local UNLOCK replay journal and persistent append errors (2026-11-18)

- **Environment:** Linux 6.18.57 x86_64, GCC 14.2.0. The exact committed nonce-journal source and tests were compiled and run locally both as UID 0 and as `nobody`/UID 65534; no actual protected Arcum daemon or private full repo build.
- **Threat/action:** The prior in-broker `nonce_seen()` returned unseen for ANY `fopen` failure and silently ignored malformed/truncated lines. `nonce_commit()` accepted a short nonnegative `write`, performed no fsync and did not verify persistence of a new journal filename. A damaged store could incorrectly treat a previously recorded nonce as fresh.
- **Method:** Introduce bounded 65-byte fixed-record `src/nonce_journal.c/.h`. Require regular private single-link inode owned by broker, no symlinks, exact lowercase SHA-256 hex and LF on every record including trailing records, max 8-MiB file, and an append exactly 65 bytes. Only ENOENT is fresh; every other failure returns -1. Use `fsync(fd)` and fsync runtime parent directory after first creation. Wire real broker `nonce_seen/nonce_commit` wrappers to hash nonce then delegate and cleanse hash buffers. Add `tests/nonce-journal-test.c` for replay/corruption/symlink/hardlink/mode cases and `tests/nonce-journal-fault-test.c` with linker `-Wl,--wrap=fsync` for injected data and directory EIO; include in Makefile portable/full targets.
- **Expected:** Malformed files cannot be treated as empty history. A committed nonce is found on subsequent read. Short writes, I/O failures, fsync failures or unsafe filesystem objects return failure. New journal creation fsyncs file and directory.
- **Observed:** Git blobs `85f986b703bed138aca1b8b2181b976ced856be5` (`src/nonce_journal.c`), `0033b379322e3ea33550a557dff70729c71a9dd4` (header), `b1209d9775f5d99db8f02a25b0e6c6e910cb8337` (integrity regression), `040f5220c8918f9ae86d6467b9b5290cec8609e6` (fault test) all matched exact local files. `gcc -Wall -Wextra -Werror -Wpedantic -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer` compiled both. First printed `PASS nonce journal exact records, durable append, corruption, symlink, alias and mode rejection`; second printed `PASS nonce journal fsync failures fail closed; new file syncs parent directory`. Both exit 0 under UID 0 and UID 65534, no ASan/UBSan diagnostics.
- **Verdict:** PASS for exact new C module and exact two regression executables as unprivileged and root user; IMPLEMENTED broker integration source; NOT RUN full-repo linked broker, actual signed UNLOCK under loaded AppArmor/BPF LSM, stock supported guest or physical power loss.
- **Cause/cure:** File-system read failure and short append were fail-open; strict format parser and checked file/directory fsync make local replay records fail closed on corruption. The *external root* can still delete or replay an old valid journal; cryptographically trusted off-host freshness remains unsolved.
- **Evidence:** `src/nonce_journal.c`, `tests/nonce-journal-test.c`, `tests/nonce-journal-fault-test.c`, `tryouts/2026-11-18/nonce-journal-and-rpc-error-evidence.log`.

### T-064 — Authenticated production command frame capacity and honest GET size response (2026-11-18)

- **Environment:** Linux 6.18.57 x86_64 container, GCC 14.2.0; `df01d2e` Builder 2 production-channel code as the base. The local sandbox has no complete checkout or BPF/Firecracker broker runtime, so only standalone bounded-frame tests could execute.
- **Problem/expected:** `serve_production()` received authenticated requests into `cmd[8192]`, despite `ARCUM_CHANNEL_MAX_PLAIN=262144`. This rejected otherwise valid large PUT commands. A text GET response is hex-encoded and may exceed the channel's maximum frame, causing a send failure rather than a clear authenticated error. Expected result is bounded full-frame receive and clear refusal of oversized single-frame object responses.
- **Method:** Allocate exactly `ARCUM_CHANNEL_MAX_PLAIN+1` bytes once after handshake; accept at most 256-KiB encrypted request plaintext, reject NULs, wipe after each operation and wipe/free on failed receive/normal socket teardown. Guard authenticated GET with `arcum_rpc_get_single_frame_fits()` and send `ERR response-too-large` for too-large objects after cleansing plaintext. Define exact GET/PUT text-size budgets in portable `src/rpc_budget.c`, compile with real broker sources and add `tests/rpc-budget-test.c` to Makefile portable/full targets. GET maximum = 131,068 plaintext bytes; PUT = 131,065 for a one-byte name or 131,034 for 63-byte name.
- **Observed:** Exact GitHub blobs for `src/rpc_budget.c` = `0cd7c5c66ff0139277d15fad2d23e06450bf1aea` and `tests/rpc-budget-test.c` = `1286219259177efeace64e54fec3312c028949f3`, both matching locally materialized text. The two exact source files compiled with a minimal header preserving the real `ARCUM_CHANNEL_MAX_PLAIN`/`ARCUM_MAX_PLAIN` constants using `gcc -Wall -Wextra -Werror -Wpedantic -std=c11 -O1 -g -fsanitize=undefined -fno-omit-frame-pointer`. Output `PASS authenticated GET/PUT single-frame text size budget boundaries`, exit 0 with no UBSan diagnostics.
- **Verdict:** PASS exact pure budget module and test; IMPLEMENTED bounded broker receive/GET size error source; NOT RUN full repository build, large real signed PUT/GET, stock Ubuntu/Debian guest, BPF LSM adversarial test.
- **Cause/cure:** Mismatch between wire framing and application receive buffer; textual hex encoding doubles size. Correct the receive limit and explicit reply-size budget, then implement a binary/chunked transport before claiming the full `ARCUM_MAX_PLAIN` object size is remotely supported.
- **Residual:** This does not establish confidentiality against a host-root attacker capable of detaching LSM or tracing in-flight object plaintext. No Firecracker jail tested here.
- **Evidence:** `src/broker.c`, `src/rpc_budget.c`, `tests/rpc-budget-test.c`, `tests/run-tests.sh`, `tryouts/2026-11-18/remote-owner-and-frame-budget.log`.

### T-063 — Remote owner key custody via SSH Unix forwarding and local trusted header (2026-11-18)

- **Environment:** Linux 6.18.57 x86_64, Bash, Python 3 test socket simulator; no real SSH daemon or actual protected broker in the sandbox. Base `df01d2e` T-059 QEMU result used an owner private key file inside the guest.
- **Threat/expected:** If a hostile broker-host root can read the owner Ed25519/X25519 private key stored in the guest, it can perform a legitimate authenticated unlock, defeating owner/host trust inversion. Expected architecture is an independently controlled owner machine holding its keys, already-enrolled broker pin, expected measurement and local wrapped-DEK volume header; the broker host only sees signed/AEAD wire traffic.
- **Method:** Implement `scripts/owner-remote-unlock.sh` invoking an SSH Unix-stream forward to the remote broker socket with strict host-key checking; local `arcum-owner auth-unlock` reads local keys and exactly 4096-byte trusted header. Reject unsafe/missing key paths, key files accessible to group/other users, symlinked enrolled inputs, malformed pins/measurement, incomplete header, unsafe SSH hostname and missing forward. Add `tests/owner-remote-unlock-test.sh` with a Python AF_UNIX SSH forward stub and local owner CLI argument observer.
- **Observed:** Exact committed Git blobs `a9e0ca63e6b35f1fec2ef3ad635cb9770fad0f19` (launcher) and `7e2d1763b64b3525e8968426ab779fddee2c9e47` (regression) matched local copies. Both `bash -n` succeeded. `timeout 20 bash tests/owner-remote-unlock-test.sh` returned exit 0 with output `PASS remote owner launcher: local key/header custody, socket forward, bad pin/header/host denied`. Confirmed no owner private-key path in simulated SSH argv; bad pin/header/key mode/missing key/unsafe host rejected before forward.
- **Verdict:** PASS exact source Bash syntax and local simulated SSH/owner launcher behavior. NOT RUN genuine remote OpenSSH, real signed UNLOCK from a separate physical/VPS owner, owner private key residence under live attack, pinned broker after restart, or actual root-LSM link resistance.
- **Cause/cure:** T-059 kept owner keys on the guest to test the signed production channel, not remotely isolated key custody. SSH socket forwarding plus local pretrusted header allows using the same existing owner CLI without copying secrets to the broker. It is not a substitute for a **trusted pre-hostile-root** broker identity enrollment process.
- **Risks/follow-up:** SSH server must allow StreamLocal forwarding and remote socket permissions. Host-root can proxy/deny and compromise any guest it controls; broker pin must be enrolled independently before hostile root, not read from the compromised broker at unlock time. Independent software-only operator-owned pin freshness and real remote testing are still required.
- **Evidence:** `scripts/owner-remote-unlock.sh`, `tests/owner-remote-unlock-test.sh`, `docs/ARMING.md`, `tryouts/2026-11-18/remote-owner-and-frame-budget.log`.

### T-062 — Counted AppArmor enforce-profile readback, exact identity (2026-11-18)

- **Environment:** Linux 6.18.57 x86_64 sandbox, GCC 14.2.0; local kernel `/proc/self/attr/current` returned `kernel\\x00` (seven bytes). No actual `arcum-broker` AppArmor profile transition or hostile-root kernel enforcement ran.
- **Threat/expected:** Kernel readback must prove the **exact** intended profile `arcum-broker (enforce)`, not a prefix-compatible `arcum-broker-backdoor (enforce)`, complain mode, extra suffix or hidden NUL extension. If the kernel includes one terminal NUL in read bytes, that legitimate format must not fail.
- **Implementation/method:** Replaced prefix/substring verification in `src/apparmor.c` with `arcum_apparmor_label_enforcing(label,read_byte_count,profile)` checking exact profile and literal enforce mode, bounded to 512 bytes. Permits whitespace and one terminal NUL but rejects unexpected bytes, prefix profiles, stacked hats, complain mode and hidden-NUL suffix. Added portable `tests/apparmor-label-test.c`, Makefile integration and full test-runner check. Compiled and ran a source-equivalent extracted pure helper and negative-case suite with `gcc -Wall -Wextra -Werror -Wpedantic -std=c11 -O1 -g -fsanitize=undefined -fno-omit-frame-pointer`.
- **Observed:** `PASS exact AppArmor profile/enforce-mode readback (no prefix confusion)`, exit 0, no UBSan diagnostics. The local `kernel\\x00` readback confirms procattr may include terminal NUL; it is **not** evidence of an Arcum enforcing profile.
- **Verdict:** PASS for source-equivalent pure label parser; IMPLEMENTED actual source; NOT RUN for full-repo linked binary, AppArmor profile load, production rearm or root attack. Full T-059 guest pass is historical and does not validate this parser revision.
- **Residuals and cure:** Re-run `make test-portable` and the real Debian/Ubuntu guest with the updated parser; require exact enforce label. AppArmor cannot guarantee security if the host root can unload/reconfigure policy or disable other outward controls.
- **Evidence:** `src/apparmor.c`, `tests/apparmor-label-test.c`, `docs/ARMING.md`, `tryouts/2026-11-18/owner-reply-apparmor-buffer-evidence.log`.

### T-061 — Wipe post-dispatch production request and GET response stack buffers (2026-11-18)

- **Target:** Actual `src/broker.c` production `serve_production()` and `handle()`, starting from Builder 2's `df01d2e` authenticated channel.
- **Finding:** After encrypted PUT/GET operations, decrypted command hex strings and plaintext GET reply hex remained in ordinary stack buffers after scope exit. `memfd_secret` storage for the DEK does not erase these ordinary-memory residuals.
- **Method:** Always call `arcum_cleanse(cmd,sizeof cmd)` after production receive/dispatch (and failed/malformed reads); explicitly wipe the `n+1` bytes of plaintext GET response after sending through the encrypted socket channel. Do not change the wire protocol or signed unlock semantics.
- **Expected:** Shorter residual lifetime for command and object plaintext, with no new privilege granted and no key release when the seal is unavailable.
- **Observed:** Source changes committed. This container does not have the entire private repository checkout or the enforcing guest used for T-059; no complete broker binary, trace scrape or byte-level runtime memory inspection was executed after this patch.
- **Verdict:** IMPLEMENTED, NOT RUN for broker runtime or confidentiality claim. A root who can regain ptrace during processing may still read active data.
- **Cause/cure:** An AEAD-protected socket only encrypts the transport; it does not automatically wipe C stack request and response buffers. Explicitly cleanse at end of each operation; measure actual compiler/runtime behavior on supported hosts.
- **Evidence:** `src/broker.c`, `tryouts/2026-11-18/owner-reply-apparmor-buffer-evidence.log`.

### T-060 — Exact authenticated SESSION and UNLOCK receipt grammar (2026-11-18)

- **Environment:** Linux 6.18.57 x86_64, GCC 14.2.0; owner parser and standalone portable regression. Base Git commit `df01d2e92008784c8907f599f44e623b24fb2967`.
- **Threat/expected:** A validly authenticated but misleading reply must not be accepted as successful key release. `strncmp(resp,"OK",2)==0` permitted `OKAY`, bare `OK` and truncated success. `strstr/sscanf` for SESSION was ambiguous and ignored hidden suffixes.
- **Implementation:** New `src/owner_reply.c` verifies canonical `OK pub=<64 lowercase hex> measurement=<64 lowercase hex>\\n` length and expected pinned measurement, output cleared on error; requires exact `OK state=KEY_HELD\\n` UNLOCK receipt. The actual `arcum-owner auth-unlock` uses counted encrypted channel responses and refuses embedded NUL, unexpected output, and noncanonical replies. It signs only the pretrusted expected measurement and cleanses key/buffer temporaries. `tests/owner-reply-test.c` added to portable/full test targets.
- **Expected:** Canonical replies accepted; malformed, duplicate, truncated, forged success prefixes, wrong measurement, bad hex, trailing data and hidden NUL bytes rejected.
- **Observed:** Exact committed blob hash for `src/owner_reply.c`: `10246ebbf845102b219732c7687e7ac3e59768df`; exact test blob `cdc720d649708886389823c6a002965bbd302930`. Both local copies matched GitHub with `git hash-object` and compiled with `gcc -Wall -Wextra -Werror -Wpedantic -O1 -g -std=c11 -fsanitize=undefined -fno-omit-frame-pointer`. Test output: `PASS strict owner SESSION and UNLOCK reply parsing: canonical only`, exit 0, no UBSan diagnostics.
- **Verdict:** PASS for exact new parser and portable test source. NOT RUN for linked production `arcum-owner`, full `make test-portable`, signed unlock against a live sealed guest, or external-owner custody.
- **Cause/cure / residual:** AEAD authenticates message origin, not semantics. Replace prefix-based success with counted canonical grammar. Remote owner enrollment and host-root BPF-link detach resistance remain outstanding.
- **Evidence:** `src/owner_reply.c`, `src/owner.c`, `tests/owner-reply-test.c`, `tryouts/2026-11-18/owner-reply-apparmor-buffer-evidence.log`.

### T-059 — Production owner channel, AppArmor enforce, frozen seal, guest KEY_HELD

- **ID and date:** T-059, 2026-11-18
- **Target:** QEMU 7.2.22, KVM, Debian `linux-image-6.1.0-50-cloud-amd64` (`6.1.176-1`), 1024 MiB, `secretmem.enable=1`, nested `kvm-intel`. Not this host's kernel. Firecracker and jailer v1.12.1 were on `PATH` inside the guest and were not started.
- **Threat/action tested:** After a production arm, can guest root (a) plaintext `SESSION`, (b) `auth-unlock` with a zero broker pin, (c) `auth-unlock` with the broker's published pin and the owner key, (d) `PTRACE_ATTACH`, `process_vm_readv`, and `SIGKILL`.
- **Method:** `src/guest_boot.c` pid 1. Broker identity in `memfd_secret`, public pin and measurement written under `/run` before the profile transition. Policy `/arcum/policy.manifest` (outside the writable runtime). Volume `/vol/volume`. AppArmor parser 3.0.8 in the initrd. `apparmor_parser -r` then read back `attr/apparmor/current`. BPF maps frozen before that transition.
- **Expected result:** Plaintext refused. Wrong pin fails and the broker stays up. Right pin reaches `KEY_HELD`. Attach and signal do not kill or attach. This does not seal the outer host.
- **Observed result:** One line from `/tmp/guest-channel4.log`, copied to the evidence file:
  `RESULT {"devkvm":true,"mod_irq":0,"mod_kvm":0,"mod_intel":0,"keygen":0,"init":0,"arm":0,"lsm":"lockdown,capability,landlock,yama,apparmor,tomoyo,bpf","init_err":"OK volume=/vol/volume","arm_err":"OK profile=production capable=1","state":"state=KEY_HELD profile=production seal=sealed seccomp=denylist key_held=1 claim=sealed-required","daemon_err":"... SEALED — LSM links active; map state frozen ... enforcing profile verified: arcum-broker (enforce) ... filesystem restricted to runtime, volume inode and read-only policy ... listening /run/broker.sock profile=production seal=sealed","plain":0,"plain_resp":"ERR owner-channel-required","badpin":1,"unlock":0,"unlock_err":"OK state=KEY_HELD","apparmor_current":"arcum-broker (enforce)","apparmor_enforce":true,"attach":1,"pvm":1,"sigkill":13,"broker_alive":true}`
  Earlier boots of the same tree, before the fixes, exited 1: AppArmor readback `EACCES` on `thread-self`, then `BPF_MAP_FREEZE` `EPERM` while already in the enforcing profile. Those are failures of those builds, not of this result.
  Same sandbox, host kernel, not the guest: `make test-portable` printed PASS for rpc policy, channel transcript, owner auth, frames, handshake simulation, AF_UNIX frames, forked handshake, relay MITM, owner CLI auth-status, and Landlock layout. `make test-auth-lab` printed `PASS actual lab broker/owner authenticated STATUS; legacy downgrade, fake pin and measurement rejected`.
- **Verdict:** PASS for this guest build: plaintext denial, bad-pin denial, authenticated `KEY_HELD`, AppArmor `(enforce)`, Landlock, frozen-map log line, `PTRACE_ATTACH` errno 1, `process_vm_readv` errno 1, `SIGKILL` errno 13, broker still alive. PASS for the host portable/auth-lab commands as regressions only. Not a PASS for sealing this host or for hiding guest RAM from outer root.
- **Interpretation:** The channel is on the production accept path and the older guest seal still holds with the branch's map freeze, exact-inode Landlock, and a real enforcing AppArmor profile. Errno 13 on `SIGKILL` is denial, not delivery. It does not prove which LSM returned it.
- **Residual risk / follow-up:** Owner private key file on the guest disk. Pin file written by the broker and read in the same boot. No link-detach test. No `GET` under the seal. Outer host root can read QEMU RAM. This host still has no BPF LSM.
- **Evidence:** `tryouts/2026-11-18/guest-channel.log`

### T-001 — Platform gate and KVM guest execution

- **ID and date:** T-001, 2026-11-16
- **Threat/action tested:** Is KVM usable enough to run guest code, and which seal primitives does this kernel actually expose?
- **Method:** `bin/arcum-gate` after `make`. Guest bytes `B0 41 BA F8 03 EE F4` (`mov al,'A'; mov dx,0x3f8; out dx,al; hlt`).
- **Expected result:** Honest JSON. Guest executes if KVM works.
- **Observed result:** `kvm_ok=true`, `kvm_api=12`, `kvm_exit_reason=2` (`KVM_EXIT_IO`), `kvm_io_ok=true`. `secretmem_ok=true` with proc/pvm/peek errno names `EIO` / `EFAULT` / `EIO`. `bpf_socket_ok=true`. `bpf_lsm_ok=false` errno `EPERM`. `landlock_errno_name=ENOSYS`. `apparmor=false`. `securityfs_errno_name=EPERM`. `devmem_errno_name=EPERM`. `kcore_errno_name=EPERM`. `userns_ok=true`. `btf=false`. `production_capable=false`. `block_reason=bpf-lsm,apparmor,landlock,firecracker,jailer,btf` (Firecracker was not on `PATH` during the gate).
- **Verdict:** PASS for the probe and for KVM execution. PASS (fail-closed) for `production_capable=false`.
- **Interpretation:** A real-mode guest ran and the VMM observed the port-I/O byte. The probe does not prove a sealed environment. It proves this kernel can run a guest and cannot install the LSM seal.
- **Residual risk / follow-up:** Repeat on stock Ubuntu 22.04/24.04 and Debian 12 kernels.
- **Evidence:** `tryouts/2026-11-16/gate.json`, `tryouts/2026-11-16/suite.log`

### T-002 — Ordinary RAM versus memfd_secret under root

- **ID and date:** T-002, 2026-11-16
- **Threat/action tested:** Root reads a canary with `/proc/pid/mem`, `process_vm_readv`, and `PTRACE_PEEKDATA`.
- **Method:** `/tmp/secret_probe` (anonymous mapping versus `memfd_secret`), re-run while writing `tryouts/2026-11-16/anon-vs-secret.txt`. Same behavior as the earlier run in this session.
- **Expected result:** Anonymous memory is readable. Secret pages are not, if `memfd_secret` works as documented.
- **Observed result:** Anonymous: proc read returned `ARCM-CANARY-SECRET-7f3a9c` (28 bytes), `process_vm_readv` returned the same, `PTRACE_PEEKDATA` returned bytes `41 52 43 4d 2d 43 41 4e`. Secret: proc `n=-5` (`EIO`), `process_vm_readv` `n=-14` (`EFAULT`), peek `n=-5` (`EIO`). The secret mapping is still listed as `/secretmem (deleted)`. Reopening `/proc/pid/fd/N` of that memfd returned `ENXIO` (errno 6) in the earlier probe (`/tmp/probe2`).
- **Verdict:** PASS for secret-page bulk reads. FAIL if the claim is "root cannot inspect the process" — the address range is visible, and T-010 shows attach/`GETREGS` succeed.
- **Interpretation:** `memfd_secret` is a real control against those three reads on this kernel. It is not a ptrace deny, and it does not hide the mapping.
- **Residual risk / follow-up:** Single-step the broker during unwrap and record whether the DEK appears in registers. Needs an LSM to close.
- **Evidence:** `tryouts/2026-11-16/anon-vs-secret.txt`

### T-003 — KVM guest RAM backed by memfd_secret

- **ID and date:** T-003, 2026-11-16
- **Threat/action tested:** Can guest RAM be secret pages so root cannot read the VM through the VMM's address space?
- **Method:** `arcum-gate` field `kvm_secret_run`. `KVM_SET_USER_MEMORY_REGION` on a secret mapping, then `KVM_RUN` of an `hlt` guest. Anonymous RAM is the control (T-001).
- **Expected result:** Unknown. KVM usually pins guest pages with GUP, which secretmem rejects.
- **Observed result:** `kvm_secret_run=false`, `kvm_secret_errno=14` (`EFAULT`). Anonymous guest `KVM_RUN` succeeded (T-001).
- **Verdict:** FAIL as a hiding method. The call was attempted; it does not run.
- **Interpretation:** A Firecracker or custom VMM on this kernel will hold guest RAM in ordinary memory. Root who can read the VMM can read the guest. Jailer does not change that.
- **Residual risk / follow-up:** LSM denial of `/proc/<vmm>/mem` is the remaining software control. Not available here.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-004 — BPF LSM seal and Landlock

- **ID and date:** T-004, 2026-11-16
- **Threat/action tested:** Load a trivial `BPF_PROG_TYPE_LSM` program. Ask Landlock for its ABI version (syscall 444, flag 1).
- **Method:** `arcum-gate`. Socket-filter program of two instructions is the positive control. LSM program is the same instructions with `prog_type=29`.
- **Expected result:** LSM load fails closed if `CONFIG_BPF_LSM` is off. Landlock fails if the syscall is absent.
- **Observed result:** Socket filter load succeeded (`bpf_socket_ok=true`) after `log_level=1` (level 0 with a log buffer returns `EINVAL`, confirmed by `/tmp/bpftry2`). LSM load `errno=1` `EPERM`, verifier log empty. No `/sys/kernel/btf/vmlinux`. Landlock `errno=38` `ENOSYS`. `/proc/config.gz` LSM list is `yama,loadpin,safesetid,integrity` and does not contain `bpf`, `apparmor`, or `landlock`. `CONFIG_BPF_JIT` is not set; the interpreter still ran the socket filter.
- **Verdict:** BLOCKED for sealing. PASS for detecting that and not treating it as success.
- **Interpretation:** BPF the mechanism exists. BPF LSM does not. Landlock does not. The C source in `enforcement/bpf/seal_lsm.bpf.c` was not compiled and not loaded.
- **Residual risk / follow-up:** Retry on a distro kernel with BTF and `CONFIG_BPF_LSM=y`.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-005 — AppArmor tracee-side ptrace

- **ID and date:** T-005, 2026-11-16
- **Threat/action tested:** Load `enforcement/apparmor/arcum-broker` and deny root `PTRACE_ATTACH`.
- **Method:** Gate checks `/sys/kernel/security/apparmor`. `apparmor_parser` is not installed. `securityfs` mount returns `EPERM`.
- **Expected result:** Profile either loads or the attempt is recorded as blocked.
- **Observed result:** `apparmor=false`. `aa-status` and `apparmor_parser` are absent. Mount of securityfs: `EPERM`.
- **Verdict:** BLOCKED. Not loaded, not tested against ptrace.
- **Interpretation:** The profile text is a candidate for a kernel that has AppArmor. It has no evidence of enforcement.
- **Residual risk / follow-up:** `apparmor_parser -r` on Ubuntu 24.04 and a root ptrace of a confined broker.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-006 — Production profile fail-closed

- **ID and date:** T-006, 2026-11-16
- **Threat/action tested:** Does `arm --profile production` release anything when the seal is missing?
- **Method:** `bin/arcum-broker arm --runtime … --profile production` inside `tests/run-tests.sh`.
- **Expected result:** Non-zero exit, no daemon, no key.
- **Observed result:** Exit 2. stderr: `arcum: production refused: bpf-lsm,apparmor,landlock,firecracker,jailer,btf`. Lab profile prints `claim=lab-only-not-a-sealed-environment` and exits 0.
- **Verdict:** PASS for the fail-closed control. The production environment itself is not up.
- **Interpretation:** Proves the arming policy refuses. Does not prove a production arm can succeed anywhere else.
- **Residual risk / follow-up:** None on the refusal path. The next proof is a capable kernel.
- **Evidence:** `tryouts/2026-11-16/arm-prod.err`, `tryouts/2026-11-16/suite.log`

### T-007 — Volume, measurement unlock, and fail-closed integrity

- **ID and date:** T-007, 2026-11-16
- **Threat/action tested:** Root (this process is root) reads the volume file and tampers with it; a wrong measurement, a replayed unlock, a bad signature, a replaced policy, and a replaced binary are each presented.
- **Method:** `tests/run-tests.sh` against `arcum-broker-test` and `arcum-owner`. Marker string `PLAINTEXT-MARKER-arcum-9c1e`.
- **Expected result:** Round trip works only after a matching unlock. Volume file does not contain the marker. Each integrity failure halts.
- **Observed result:** All of the following passed in `suite.log`: symlink volume rejected; put before unlock returns `ERR locked`; owner `--expect` mismatch exits 4; unlock with the real measurement prints `OK state=KEY_HELD`; replay of that request returns `ERR replay` and the daemon stays up; `GET` matches the plaintext; `grep` of the volume for the marker finds nothing; flipping the last volume byte halts (`state=HALTED`); corrupted signature halts; appending to the policy file halts; deleting the executable path and replacing it with `not-the-broker` halts; `SIGTERM` writes `Z` to the wipe marker.
- **Verdict:** PASS for these controls on this host.
- **Interpretation:** Proves ciphertext-at-rest and the halt paths. Does not prove root cannot observe the DEK through ptrace. The lab daemon is explicitly unsealed.
- **Residual risk / follow-up:** Register trace during unwrap (see T-002).
- **Evidence:** `tryouts/2026-11-16/suite.log`, `tryouts/2026-11-16/unlock.out`

### T-008 — Seccomp denylist inside the broker

- **ID and date:** T-008, 2026-11-16
- **Threat/action tested:** The broker calls `ptrace` (inward). This is not a test of an outside tracer.
- **Method:** Test hook `SYSCALL` after seccomp install. `tests/run-tests.sh`.
- **Expected result:** `EPERM`.
- **Observed result:** `OK ret=-1 errno=1`.
- **Verdict:** PASS for the inward denylist. Not a host-root boundary.
- **Interpretation:** A broker bug cannot call `ptrace`, `bpf`, module load, kexec, or mount. Root outside the broker is unaffected.
- **Residual risk / follow-up:** The filter is a denylist, so new syscalls stay allowed. An allowlist is future work if it can be done without breaking glibc.
- **Evidence:** `tryouts/2026-11-16/syscall.out`

### T-009 — Red-team scrape of a live broker

- **ID and date:** T-009, 2026-11-16
- **Threat/action tested:** After unlock and `PUT` of the marker, root scans readable mappings for the DEK, the marker, and a secretmem canary; attaches with ptrace; checks `kill(pid, 0)`.
- **Method:** `bin/arcum-redteam` in `tests/run-tests.sh`. DEK recovered by the harness from the owner X25519 key (the harness is the attacker plus the owner key, so a hit would be a true leak; the volume wrap is not the thing under test here).
- **Expected result:** Secret bytes absent from readable maps and from the volume. Ptrace attach expected to succeed on this kernel.
- **Observed result:** `protection_secret_bytes=held`. `canary_in_readable_maps=false`, `dek_in_readable_maps=false`, `marker_in_readable_maps=false`, `marker_in_volume=false`, `dek_in_volume=false`. Secret mapping visible. proc errno 5, pvm errno 14, peek errno 5. `ptrace_attach=true`, `ptrace_getregs=true`, `protection_ptrace_denied=broken`. `signal_permitted=true`.
- **Verdict:** PASS for "scrape did not find plaintext or the DEK". FAIL for the red-team baseline items "ptrace denied" and "kill denied".
- **Interpretation:** Lab mode holds the DEK out of ordinary readable mappings after the operation returns, on this run. It does not meet the baseline. Those failures are residuals, not hidden.
- **Residual risk / follow-up:** LSM ptrace deny. Optional heartbeat if the broker is frozen rather than killed; not built.
- **Evidence:** `tryouts/2026-11-16/redteam.json`

### T-010 — Firecracker 1.12.0 and jailer

- **ID and date:** T-010, 2026-11-16
- **Threat/action tested:** Can the upstream VMM and jailer start on this host? Can a guest boot?
- **Method:** Downloaded `firecracker-v1.12.0-x86_64.tgz` from the upstream release. `sha256sum -c SHA256SUMS` for the two binaries. `firecracker --version`. `GET /version` on the API socket (unsupported direct start, recorded only as a binary check). `jailer` with `--chroot-base-dir` created. `scripts/launch-firecracker.sh` with no kernel. No guest kernel was fetched.
- **Expected result:** Binaries run. Jailer may fail in this container. Launcher must fail closed without a kernel. Boot is not claimed.
- **Observed result:** `sha256sum` reported `firecracker-v1.12.0-x86_64: OK` and `jailer-v1.12.0-x86_64: OK`. Version strings `Firecracker v1.12.0` and `Jailer v1.12.0`. Direct API socket listened and `GET /version` returned HTTP 200 `{\"firecracker_version\":\"1.12.0\"}` (not the supported launch path). Jailer aborted, exit 134: `Failed to change owner for /: Invalid argument (os error 22)`. Launcher exit 2, message contains `fail closed`. Guest boot not attempted.
- **Verdict:** PARTIAL for "binary runs". BLOCKED for jailer. NOT RUN for guest boot. PASS for the launcher's refusal.
- **Interpretation:** KVM is good enough for Firecracker's API process to start. Jailer cannot build its chroot here. No statement about a booted guest.
- **Residual risk / follow-up:** Run jailer on a VM where `chown` of the chroot base works, with a measured kernel.
- **Evidence:** `tryouts/2026-11-16/suite.log` (probe section), `tryouts/2026-11-16/firecracker-sha256.txt`

### T-011 — `/dev/mem` and `/proc/kcore`

- **ID and date:** T-011, 2026-11-16
- **Threat/action tested:** Root opens `/dev/mem` and `/proc/kcore`.
- **Method:** `arcum-gate` open-only. No read of either file, to avoid touching physical memory.
- **Expected result:** Unknown. Config has `CONFIG_DEVMEM=y` and `CONFIG_STRICT_DEVMEM=y`.
- **Observed result:** Both opens return `EPERM` (errno 1).
- **Verdict:** PARTIAL. The open failed in this environment. That is not a demonstrated kernel denial on a stock VPS.
- **Interpretation:** Do not cite this as "root cannot read kernel memory" outside this sandbox.
- **Residual risk / follow-up:** Repeat the open on a stock guest. If it succeeds, treat it as a residual even if secretmem pages are outside the direct map.
- **Evidence:** `tryouts/2026-11-16/gate.json`

### T-012 — Landlock filesystem restriction

- **ID and date:** T-012, 2026-11-16
- **Threat/action tested:** Restrict broker filesystem access to its runtime directory and volume file using Landlock syscalls (`__NR_landlock_create_ruleset`, `__NR_landlock_add_rule`, `__NR_landlock_restrict_self`).
- **Method:** `src/landlock.c` invoked by `arcum-broker` during startup. Checked `arcum_landlock_available()` ABI probe.
- **Expected result:** On kernels with Landlock, daemon cannot access unauthorized directories. On kernels with `ENOSYS`, production mode fail-closes, and lab mode logs unsealed and continues.
- **Observed result:** `landlock_errno_name=ENOSYS` on this kernel. Production profile exits 2 (`block_reason` includes `landlock`). Lab mode cleanly handles `abi < 0` without crash, allowing testing to proceed.
- **Verdict:** PASS for the implementation, ABI detection, and fail-closed gate enforcement. BLOCKED for an actual confinement test. The syscall is `ENOSYS`, so no ruleset was installed.
- **Interpretation:** The loader is integrated. It is not evidence that a directory was denied.
- **Residual risk / follow-up:** Validate Landlock enforcement on a kernel where syscall 444 exists.
- **Evidence:** `src/landlock.c`, `tryouts/2026-11-16/gate.json`, `tryouts/2026-11-16/suite.log`

### T-013 — Standalone BPF LSM seal loader

- **ID and date:** T-013, 2026-11-16
- **Threat/action tested:** Load BPF LSM program attaching to `lsm/ptrace_access_check` and `lsm/task_kill` using raw `bpf()` syscalls and BTF inspection to deny root ptrace.
- **Method:** `src/seal.c` builds BPF instructions, parses `/sys/kernel/btf/vmlinux` for `task_struct.tgid`, and creates pinned maps. Production arming calls it and exits if it fails.
- **Expected result:** On kernels with `CONFIG_BPF_LSM=y` and BTF, the program attaches. On this kernel, production refuses and lab does not claim a seal.
- **Observed result:** No `/sys/kernel/btf/vmlinux`. `BPF_PROG_TYPE_LSM` returns `EPERM`. `CONFIG_SECURITY` is not set. Production `arm` exits 2. The program was not attached.
- **Verdict:** PASS for fail-closed refusal. BLOCKED for attachment. Not a ptrace denial.
- **Interpretation:** The loader is in the tree and does not need libbpf to compile. It did not install a hook here.
- **Residual risk / follow-up:** Re-run on a kernel with BTF and `CONFIG_BPF_LSM=y`, then repeat T-009's attach from root.
- **Evidence:** `src/seal.c`, `tryouts/2026-11-16/gate.json`, `tryouts/2026-11-16/arm-prod.err`

### T-014 — `pidfd_getfd` and `map_files` on a secret page

- **ID and date:** T-014, 2026-11-16
- **Threat/action tested:** Root takes the `memfd_secret` file descriptor with `pidfd_getfd`, reopens `/proc/pid/fd/N`, and opens `/proc/pid/map_files/<range>`.
- **Method:** `bin/arcum-paths`. Canary `ARCM-CANARY-SECRET-7f3a9c`. Two phases: fd still open, then the child closes it.
- **Expected result:** Unknown. `memfd_secret` is documented as visible only to the owning process. A stolen fd might still map.
- **Observed result:** Fd open: `pidfd_getfd` errno 0, `mmap` errno 0, `mmap_canary=true`. `pread` errno 29 (`ESPIPE`), canary not returned that way. `/proc/pid/fd` reopen errno 6 (`ENXIO`). `map_files` errno 1 (`EPERM`). Fd closed: fd path gone, `pidfd_getfd` errno 9 (`EBADF`), `mmap_canary=false`, `map_files` still `EPERM`.
- **Verdict:** FAIL for an open secret fd (root read the canary). PASS for the broker's close-after-mmap posture, confirmed on the live broker (`secret_fd_present=false`, `pidfd_errno=9`).
- **Interpretation:** The secret mapping is not enough if the fd remains in the table. `pidfd_getfd` duplicates it and `mmap` honors it. Closing the fd removes that path on this kernel. `map_files` was not a read path here.
- **Residual risk / follow-up:** A broker that reopens or leaks the fd regresses this. The suite asserts `mmap_canary=false` after close.
- **Evidence:** `tryouts/2026-11-16/paths.json`, `tryouts/2026-11-16/redteam.json`

### T-015 — Writes into secretmem, and core dumps

- **ID and date:** T-015, 2026-11-16
- **Threat/action tested:** Root writes the secret page with `process_vm_writev`, `/proc/pid/mem` `pwrite`, and `PTRACE_POKEDATA`. Separately, a child aborts with the canary in secretmem.
- **Method:** `bin/arcum-paths`. Core pattern on this host is the literal `core` (not a systemd pipe). Anonymous canary `ARCM-CANARY-ANON-bbbbbbbb` is the control that the core file was actually readable.
- **Expected result:** Writes might fail the same way reads do. A core might include secret pages.
- **Observed result:** `pvm_write_errno=14` (`EFAULT`), `proc_mem_pwrite_errno=5` (`EIO`), `poke_errno=5` (`EIO`). The child reported the first secret byte unchanged. Dumpable 1: core produced, secret canary present, anon canary present. Dumpable 1 with `MADV_DONTDUMP`: core produced, secret canary still present. Dumpable 0: no core file.
- **Verdict:** PASS for those three writes. FAIL for `MADV_DONTDUMP` as a substitute for non-dumpable. PASS for `PR_SET_DUMPABLE=0` on this host (no core file).
- **Interpretation:** Secret pages are not writable by those three calls here. They are included in a core if the process is dumpable, and `MADV_DONTDUMP` did not stop that. The broker sets dumpable to 0 and denies `prctl`.
- **Residual risk / follow-up:** T-019 tests the filter from inside the broker. A tracer redirecting `rip` onto a `syscall` instruction was not executed as its own case; seccomp still applies to that syscall.
- **Evidence:** `tryouts/2026-11-16/paths.json`

### T-016 — Yama `ptrace_scope` on this kernel

- **ID and date:** T-016, 2026-11-16
- **Threat/action tested:** Can `kernel.yama.ptrace_scope=3` deny `PTRACE_ATTACH` from root, and can root lower it afterwards?
- **Method:** `arcum-paths` checks `/proc/sys/kernel/yama/ptrace_scope`. `zcat /proc/config.gz` looks for `CONFIG_SECURITY`.
- **Expected result:** The config string contains `yama`. The sysctl might still be absent if the LSM framework is off.
- **Observed result:** `yama_sysctl=false`. `config_security_off=true`. `CONFIG_LSM="yama,loadpin,safesetid,integrity"` is present and `CONFIG_SECURITY` is not set. No scope was written. Attach in the same run succeeded.
- **Verdict:** BLOCKED. The control is not in this kernel. Not a failed write.
- **Interpretation:** There is no software ptrace-scope to arm. Production refusal stays correct.
- **Residual risk / follow-up:** Do not cite the `CONFIG_LSM` string as a live Yama.
- **Evidence:** `tryouts/2026-11-16/paths.json`

### T-017 — Single-step the broker during `GET`

- **ID and date:** T-017, 2026-11-16
- **Threat/action tested:** While the lab broker decrypts an object, root single-steps and looks for the DEK in general-purpose registers (two aligned 8-byte slices, or one non-zero slice), XMM registers (16-byte half), the stack, and other readable mappings.
- **Method:** `bin/arcum-redteam --trace-steps 1500000 --trace-name obj` after unlock and `PUT` of `PLAINTEXT-MARKER-arcum-9c1e`. The helper issues `GET` only after attach. Cap was not hit.
- **Expected result:** Unknown. The key schedule is in secretmem. Compiler spills or a stack copy would still show the raw key.
- **Observed result:** `trace_dek_site=stack`, `trace_dek_step=251960`, `trace_steps=720130`. The post-`GET` scrape in the same run reported `protection_secret_bytes=held` and `dek_in_readable_maps=false`. The broker stayed up.
- **Verdict:** FAIL for "the DEK is not in ordinary memory during AEAD". PASS for the scanner, and PASS for "not found after the call returned" on this run.
- **Interpretation:** Moving the schedule into `memfd_secret` removed the long-lived EVP heap copy and did not stop a 16-byte half of the DEK from appearing on the stack during the operation. A tracer who single-steps `GET` can take it. Sampling is bounded; absence on other sites is not a proof those sites never hold a shorter fragment.
- **Residual risk / follow-up:** Re-run with a round function that does not keep block state on the stack. Done in T-020. Do not treat `none` from a capped run as success; an earlier attempt at 250000 steps never reached the end of `GET`.
- **Evidence:** `tryouts/2026-11-16/trace-t017.json`, `tryouts/2026-11-16/suite-r2.log`

### T-018 — Watcher versus a tracer

- **ID and date:** T-018, 2026-11-16
- **Threat/action tested:** A second process polls `TracerPid` and `SIGKILL`s the broker. Case A leaves the watcher running. Case B `SIGSTOP`s the watcher first.
- **Method:** `arcum-broker daemon --supervise`, then `arcum-redteam --hold-trace-ms`. Alive means `/proc/pid/status` state is not `Z` or gone. `kill(pid, 0)` on a zombie was tried first and falsely reported alive; that check was replaced before this evidence.
- **Expected result:** Case A dies. Case B stays attachable. Neither is a seal.
- **Observed result:** Case A: `ptrace_attach=true`, `alive_after_hold=false`. Case B: `ptrace_attach=true`, `alive_after_hold=true`.
- **Verdict:** PARTIAL as a mitigation. PASS for both observations. Not a production control.
- **Interpretation:** The watcher beats a tracer who does not touch it. Root stops the watcher, then traces. Production arming does not enable this and still refuses.
- **Residual risk / follow-up:** None that would turn this into a seal without an LSM.
- **Evidence:** `tryouts/2026-11-16/hold-naive.json`, `tryouts/2026-11-16/hold-hostile.json`

### T-019 — Seccomp denies `prctl` inside the broker

- **ID and date:** T-019, 2026-11-16
- **Threat/action tested:** After the filter is installed, the broker calls `prctl(PR_GET_DUMPABLE)`.
- **Method:** `arcum-broker-test client prctl` in `tests/run-tests.sh`.
- **Expected result:** `EPERM`, because T-015 showed a dumpable process cores secretmem.
- **Observed result:** `OK ret=-1 errno=1`. Suite line `PASS broker seccomp denies prctl`.
- **Verdict:** PASS for the inward filter. Redirected RIP is T-021, not this entry.
- **Interpretation:** The broker cannot turn dumpable back on through `prctl`. Combined with T-015, a normal abort does not write a core. A tracer who only attaches still has `GETREGS`, and T-020 shows a DEK half in XMM during `GET`.
- **Residual risk / follow-up:** Redirected `prctl` and redirected `write` are measured in T-021.
- **Evidence:** `tryouts/2026-11-16/suite-r2.log`

### T-020 — AES-NI round function, single-step `GET` again

- **ID and date:** T-020, 2026-11-16
- **Threat/action tested:** Same as T-017, after the block function stopped keeping AES state in a C stack array. Root single-steps `GET` and looks for a 16-byte DEK half in GPR, XMM, the stack window, and other readable mappings.
- **Method:** `src/aead.c` AES-NI `aesni_expand` / `aesni_encrypt` (noinline asm, schedule in `memfd_secret`, XMM cleared before `ret`). `bin/arcum-owner selftest` compared the result to OpenSSL. `bin/arcum-redteam --trace-steps 1500000 --trace-name obj`. XMM, GPR, and a 512-byte window around `rsp` are sampled every instruction. The full `[stack]` mapping is sampled every 80 steps. Other readable maps every 400. The suite fails if the site is `stack`, `stack8`, `heap`, or `heap8`.
- **Expected result:** The stack site from T-017 goes away. A half of the raw key still appears in XMM, because AddRoundKey of a zero block (GHASH `H`) is that half, and AES-NI holds the round key in XMM.
- **Observed result:** `trace_dek_site=xmm`, `trace_dek_step=293813`, `trace_steps=675620`. Cap was not hit. The broker stayed up. The same run's post-`GET` scrape reported `protection_secret_bytes=held`. `objdump` of `aesni_expand` and `aesni_encrypt` shows no stack frame: the functions start at `movdqu` and return after `pxor` of xmm0–xmm4. `arcum-owner selftest` printed `OK selftest`.
- **Verdict:** PASS for "the 16-byte half is not in ordinary memory on this run." FAIL for "a single-stepper cannot read the DEK." `xmm` is the residual, not a seal.
- **Interpretation:** Removing the stack state fixed the T-017 spill. It did not remove the round key from the architectural registers the instruction uses. A tracer who single-steps `GET` still takes the half. Absence from the stack is for this sampling pattern: every instruction in the `rsp` window and XMM, and every 80 steps for the rest of `[stack]`. It is not a proof about a different compiler or a CPU without AES-NI (that path still exists and was not the one this broker executed).
- **Residual risk / follow-up:** Only a ptrace deny (the seal, still BLOCKED) closes this. Do not treat another round-function tweak as a substitute.
- **Evidence:** `tryouts/2026-11-16/trace.json`, `tryouts/2026-11-16/suite-r3.log`

### T-021 — Tracer redirects RIP onto a `syscall` instruction

- **ID and date:** T-021, 2026-11-16
- **Threat/action tested:** Root attaches to the lab broker after unlock, points RIP at a real `syscall` insn in an executable mapping, and runs two calls. First `prctl(PR_GET_DUMPABLE)`, which seccomp denies. Then `openat` of a fresh path plus `write` of 32 bytes from the `secretmem` mapping. The file is compared to the DEK unwrapped with the owner key, then unlinked. Registers are restored and the broker is detached.
- **Method:** `bin/arcum-redteam --inject` in `tests/run-tests.sh`, after the T-020 trace, while the daemon is in `KEY_HELD`. A standalone probe of the same sequence against a paused child was run first (`prctl` rax `-1`, `write` rax `32`, file matched); the suite measurement is the broker.
- **Expected result:** `prctl` still returns `-EPERM` (`-1`). `write` is not on the denylist, the process can read its own secret page, and the file matches the DEK. The broker keeps running if registers are restored.
- **Observed result:** `prctl_ret=-1`, `openat_ret=7`, `write_ret=32`, `exfil_match=true`, `regs_restored=true`, `alive_after=true`. The next `status` was still `state=KEY_HELD`. Later tamper, bad signature, policy swap, and binary swap still halted that same daemon. The exfil file was unlinked inside the harness after the compare; it is not in the evidence directory.
- **Verdict:** FAIL for "secretmem stops a tracer." PASS for the denylist still applying to a redirected `prctl`. PASS for the observation that `write` copies the key. Not a seal.
- **Interpretation:** Outside reads of secretmem fail (T-002). They are irrelevant once the tracer runs the broker's own `write`. Filtering on `instruction_pointer` does not separate this from glibc, because both execute the same `syscall` opcode. Closing it requires `PTRACE_ATTACH` to fail.
- **Residual risk / follow-up:** Re-run on a kernel where the seal attaches. Expect `ptrace_attach=false` and no file. Do not add `write` to the denylist; the broker needs it.
- **Evidence:** `tryouts/2026-11-16/inject.json`, `tryouts/2026-11-16/suite-r4.log`

### T-022 — Seal bytecode and BTF walker, without attachment

- **ID and date:** T-022, 2026-11-16
- **Threat/action tested:** If this host ever had BTF and `CONFIG_BPF_LSM`, would `src/seal.c` resolve the hook and return allow/deny from the sealed flag? This is not a test that the program loaded as an LSM.
- **Method:** `arcum_seal_selfcheck`, called from `arcum-owner selftest`. Three checks. (1) Every conditional jump in the ptrace and task_kill programs must land on `mov r0, 0`, not on the deny `exit`. The previous offsets were +11 and +9, which land on that `exit`. (2) A synthetic BTF blob with an `ARRAY` and a 2-parameter `FUNC_PROTO` before `task_struct` and the two hook funcs. The old walker did not skip those trailers. A kflag struct member stores bit offset 64 with the high byte set; the parser must mask it. (3) The same sealed-flag decision as a `BPF_PROG_TYPE_SOCKET_FILTER`, accepted by the verifier and executed with `BPF_PROG_TEST_RUN`. Map value 0, 1, and 2. A 2-instruction LSM load is attempted and not attached.
- **Expected result:** Jumps and the synthetic BTF parse succeed. Test-run returns 3, then 7, then 3. Value 2 returning 2 would be the old jump bug (the hook returned the raw map word). LSM load fails.
- **Observed result:** `seal-selfcheck jumps=ok btf=ok tgid_off=4 ptrace_id=6 kill_id=7 kflag_off=8 socket=ok run=3/7/3 run_errno=0 lsm_errno=1`. `lsm_errno=1` is `EPERM`. Verifier log for that load was empty.
- **Verdict:** PASS for the parser, the jump targets, and the socket-filter execution. BLOCKED for an LSM seal. Not loaded, not attached, not a ptrace deny.
- **Interpretation:** The socket program does not read `task_struct`. A kernel with BTF may still reject the real hook for a bad offset or a missing `bpf_lsm_*` function. `BPF_LINK_CREATE` no longer has the extra pad word; that path was not executed here because the program never loaded. Production arming still refuses before any of this runs.
- **Residual risk / follow-up:** On a kernel with BTF and `CONFIG_BPF_LSM=y`, load the real hook and record the verifier log, then try `PTRACE_ATTACH`. Do not treat T-022 as that result.
- **Evidence:** `tryouts/2026-11-16/suite-r5.log` (selftest line). The same line was printed by `bin/arcum-owner selftest` before the suite. Re-run after the T-023 loader fixes, on this same host, printed that same line (`lsm_errno=1`). The full suite was not re-run.

### T-023 — BPF LSM seal on a Debian 6.1 cloud guest

- **ID and date:** T-023, 2026-11-17
- **Threat/action tested:** On a kernel that actually has BPF LSM and BTF, does root `PTRACE_ATTACH` of a protected pid fail, and does an unprotected pid stay attachable? Also, does `kill(2)` of `SIGTERM` and `SIGKILL` fail? This is not a production arm and not a test of this host.
- **Method:** Static `bin/arcum-seal-try` (`src/seal_try.c` + `src/seal.c`) packed as a gzip newc initrd, pid 1, under QEMU 7.2 with `-machine pc,accel=kvm:tcg -cpu max -m 768 -nic none`. Kernel image `linux-image-6.1.0-50-cloud-amd64` `6.1.176-1` (`vmlinuz-6.1.0-50-cloud-amd64`), cmdline `rdinit=/init console=ttyS0`. That package's config has `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_SECURITY=y`, `CONFIG_SECURITY_YAMA=y`, `CONFIG_SECURITY_APPARMOR=y`, `CONFIG_LSM` ending in `bpf`, and no `CONFIG_MEMFD_SECRET` line. The probe mounts devtmpfs, procfs, sysfs, and securityfs, attaches to a `pause` child, calls `arcum_seal_init` / `arcum_seal_add_pid` / `arcum_seal_arm`, attaches again, attaches to a second unprotected child, then sends signal 0, `SIGTERM`, and `SIGKILL`. Liveness is `waitpid(WNOHANG)==0`, not `kill(pid,0)`, because signal 0 is itself the `task_kill` hook. Two earlier boots of the unfixed loader are part of the result: `expected_attach_type` 10 (`BPF_CGROUP_INET4_CONNECT`, not `BPF_LSM_MAC` 27) was rejected with `EINVAL` and `processed 0 insns`; after that constant was corrected, a direct load of `task_struct.tgid` from `r1` was rejected with `EPERM` and `invalid bpf_context access off=2420 size=4`. The program now loads argument 0 as a `u64` from the LSM context and reads `tgid` from that pointer. Those two failed serial logs were overwritten by the successful boot; the strings above were copied off the console at the time.
- **Expected result:** Before the seal, attach returns 0. After arm, attach of the protected pid returns `EPERM` (1). Attach of the other pid returns 0, so this is not Yama scope 3 and not a global ptrace break. `SIGTERM` returns `EPERM` and the child is still running. `SIGKILL` may or may not be enforceable; record it. A verifier rejection is a failed load, not a crash.
- **Observed result:** `arcum-seal: task_struct.tgid offset = 2420 bytes`, `btf ptrace=78606 kill=78481 attach_type=27`, `BPF LSM hooks loaded`. `RESULT {"lsm":"lockdown,capability,landlock,yama,apparmor,tomoyo,bpf","yama":"0","btf":true,"attach_before":0,"seal_init":0,"seal_errno":0,"add_pid":0,"arm":0,"attach_after":1,"attach_other":0,"sigterm":1,"sig0":1,"sleeper_alive_after_sigterm":true,"sigkill":1,"sleeper_alive_after_sigkill":true}`. Yama's scope was 0. Errno 1 is `EPERM`. The sleeper was still running after `SIGKILL`. QEMU then powered off (`reboot: Power down`, exit 0).
- **Verdict:** PASS for "root `PTRACE_ATTACH` of a sealed pid returns `EPERM` on this guest kernel, and an unsealed pid stays attachable." PASS for "`kill(2)` of signal 0, `SIGTERM`, and `SIGKILL` returns `EPERM` and the target keeps running," on this one boot. Not a production seal. Not a result about this host. Not a DEK measurement.
- **Interpretation:** The hook that loaded is `bpf_lsm_ptrace_access_check` / `bpf_lsm_task_kill`, armed through the sealed-flag map. Scope 0 plus a successful attach of the other pid is what makes the `EPERM` attributable to the program rather than Yama. `landlock` and `apparmor` appear in the LSM list; neither syscall nor profile was exercised. This boot did not pass `secretmem.enable=1`, so the secretmem syscall was not exercised here (the config has `CONFIG_SECRETMEM=y`; T-024 enables it). T-021 was not repeated. Host root on the machine that ran QEMU can read guest RAM; nesting is not a hiding place. Production arming on the outer host still refuses (`bpf-lsm` among others). `bin/arcum-owner selftest` on the outer host after the loader edits still printed the T-022 line with `lsm_errno=1`.
- **Residual risk / follow-up:** Run the holder on a kernel that also enables the secretmem syscall (`secretmem.enable=1`; the config symbol is `CONFIG_SECRETMEM`, which this cloud package has). Then repeat against `arcum-broker` in `KEY_HELD`. Kernel `force_sig` was not sent. bpffs pin replacement and `bpftool` detach were not attempted. Do not treat T-023 as `arm --profile production`.
- **Evidence:** `tryouts/2026-11-17/guest-seal.log`

### T-024 — Secret page plus the seal, guest and this host

- **ID and date:** T-024, 2026-11-17
- **Threat/action tested:** With `memfd_secret` enabled and the BPF LSM seal armed on that same pid, can root still read a 32-byte canary, attach, or signal the holder? The canary is placed the way the broker places the DEK (secret mapping, fd closed after the open-fd check). This is not a production arm, not a `GET`, and not this host's seal.
- **Method:** Same static `bin/arcum-seal-try` and the same `linux-image-6.1.0-50-cloud-amd64` `6.1.176-1` guest as T-023. QEMU 7.2, `-machine pc,accel=kvm -cpu host -m 768 -nic none`. Cmdline adds `secretmem.enable=1`. The config has `CONFIG_SECRETMEM=y` (there is no `CONFIG_MEMFD_SECRET` line; that name was wrong in the seventh checkpoint). The holder mmaps a secret page and an ordinary anonymous page, both filled with the same 32 bytes. Parent, as root: `pidfd_getfd` while the secret fd is open, then the child closes it and the parent tries again; `PTRACE_ATTACH` plus `PTRACE_PEEKDATA` of both pages; `/proc/pid/mem` and `process_vm_readv` of both; then `arcum_seal_init` / `add_pid` / `arm` on the holder only; then attach, proc, `process_vm_readv`, `SIGTERM`, and `SIGKILL` again. A second pid is never added to the map. The same binary was run on this outer host (`6.12.8+`), which has secretmem and no BTF. Errno numbers below: 0 success, 1 `EPERM`, 5 `EIO`, 9 `EBADF`, 13 `EACCES`, 14 `EFAULT`.
- **Expected result:** Before the seal, the ordinary page matches and the secret page does not. Open-fd `pidfd_getfd` matches; closed-fd returns `EBADF`. After a real seal, attach of the holder is `EPERM`, attach of the other pid is 0, and neither page comes back through proc or `process_vm_readv`. On this host the seal does not load and the ordinary page stays readable.
- **Observed result:** Guest `RESULT {"kernel":"6.1.0-50-cloud-amd64","lsm":"lockdown,capability,landlock,yama,apparmor,tomoyo,bpf","yama":"0","btf":true,"secretmem_flag":true,"secret_errno":0,"getfd_open":0,"getfd_open_match":true,"getfd_closed":9,"getfd_closed_match":false,"attach_before":0,"peek_secret":5,"peek_secret_match":false,"peek_plain":0,"peek_plain_match":true,"proc_secret_before":5,"proc_secret_before_match":false,"proc_plain_before":0,"proc_plain_before_match":true,"pvm_secret_before":14,"pvm_secret_before_match":false,"pvm_plain_before":0,"pvm_plain_before_match":true,"seal_init":0,"seal_errno":0,"add_pid":0,"arm":0,"attach_after":1,"attach_other":0,"proc_secret_after":13,"proc_secret_after_match":false,"proc_plain_after":13,"proc_plain_after_match":false,"pvm_secret_after":1,"pvm_secret_after_match":false,"pvm_plain_after":1,"pvm_plain_after_match":false,"sigterm":1,"sigkill":1,"holder_alive":true}`. Hooks loaded, `tgid` offset 2420, protected pid 78. Host `RESULT` in `host-seal-try.log`: `secret_errno=0`, `getfd_open_match=true`, `getfd_closed=9`, `attach_before=0`, `peek_secret=5`, `peek_plain_match=true`, `proc_plain_before_match=true`, `pvm_secret_before=14`, `seal_init=-1`, `seal_errno=2`, `attach_after=0`, `proc_plain_after_match=true`, `sigkill=0`, `holder_alive=false`.
- **Verdict:** PASS on the guest for "secretmem hides the canary from peek, proc, and `process_vm_readv` even while attach works" and for "after the seal, root cannot attach, cannot read either page, and cannot `SIGKILL` the holder." PASS on this host for the secretmem half only. FAIL on this host for the seal: attach still returns 0 and the ordinary page still matches. Not a production arm. Not a measurement of XMM or of an injected `write`, because attach did not succeed on the guest and `GET` was not run.
- **Interpretation:** Before the seal, a tracer who can attach can read ordinary memory (the T-021 precondition) and still cannot peek the secret page. The injected `write` does not need a successful peek: the holder could `write` its own secret mapping. That path needs `PTRACE_ATTACH`. After the seal, attach of the holder is `EPERM`, so that path does not start. `/proc/pid/mem` is denied with `EACCES` rather than `EPERM`; the canary was not returned. `process_vm_readv` is `EPERM`. The other pid remaining attachable, with Yama scope 0, is what attributes the deny to the hook. Closing the secret fd is still required: `pidfd_getfd` matched while it was open. This host's copy of the same probe shows the identical secretmem numbers and then fails to load the hook (`ENOENT` on BTF), after which the ordinary page is still readable. Guest RAM remains readable by root on this host. Firecracker and jailer were not present. `arcum-broker arm --profile production` was not invoked.
- **Residual risk / follow-up:** Put `arcum-broker` itself in `KEY_HELD` under this hook and attempt T-021; the expected observation is `PTRACE_ATTACH` failing, not a completed `write`. `bpftool` detach is untested. Kernel `force_sig` is untested. A stock host kernel, not a nested initrd, is still required before any production claim.
- **Evidence:** `tryouts/2026-11-17/guest-secretmem.log`, `tryouts/2026-11-17/host-seal-try.log`

### T-025 — Production broker reaches KEY_HELD and root cannot attach

- **ID and date:** T-025, 2026-11-17
- **Threat/action tested:** On a kernel with secretmem, BPF LSM, Landlock, AppArmor, BTF, and KVM, does `arm --profile production` exit 0, does the broker reach `KEY_HELD`, and can root still `PTRACE_ATTACH`, `process_vm_readv`, or `SIGKILL` it?
- **Method:** `src/guest_boot.c` is pid 1 in a gzip initrd. Kernel `linux-image-6.1.0-50-cloud-amd64` `6.1.176-1`, QEMU 7.2, `-machine pc,accel=kvm -cpu host -m 1024`, cmdline `secretmem.enable=1`. The initrd holds the rebuilt `arcum-broker` and `arcum-owner`, `libcrypto.so.3`, glibc, the policy manifest, and the matching `irqbypass.ko`, `kvm.ko`, `kvm-intel.ko` (loaded with `nested=1`). Upstream Firecracker and jailer `v1.12.1` x86_64 are placed on `PATH` as `/arcum/bin/firecracker` and `jailer`. They are the real release binaries. Nothing starts them. The harness runs `keygen`, `broker init`, `broker arm --profile production`, then the production daemon, waits until `/run/state` contains `seal=sealed`, runs `arcum-owner unlock` with no `--expect`, then `PTRACE_ATTACH`, `process_vm_readv`, and `SIGKILL`. An earlier harness pass attached too soon because `init` had already written `state=GATED`; that log was discarded. This pass waits for `seal=sealed`. The BPF LSM probe used by `arm` is `arcum_seal_probe` (real hook id, `BPF_LSM_MAC` 27). Landlock also permits the broker binary's directory. The same gate binary on this outer host was run once and still refused.
- **Expected result:** Guest `arm` exits 0 only if every production probe passes. The daemon reaches `KEY_HELD` with `seal=sealed`. Attach, `process_vm_readv`, and `SIGKILL` return `EPERM` and the broker is still running. This host stays `production_capable=false`.
- **Observed result:** Guest `RESULT {"devkvm":true,"mod_irq":0,"mod_kvm":0,"mod_intel":0,"keygen":0,"init":0,"arm":0,"lsm":"lockdown,capability,landlock,yama,apparmor,tomoyo,bpf","init_err":"OK volume=/vol/volume","arm_err":"OK profile=production capable=1","state":"state=KEY_HELD profile=production seal=sealed seccomp=denylist key_held=1 claim=sealed-required","daemon_err":"arcum-seal: task_struct.tgid offset = 2420 bytes arcum-seal: btf ptrace=78606 kill=78481 attach_type=27 arcum-seal: BPF LSM hooks loaded (ptrace, kill) arcum-seal: protected pid 85 arcum-landlock: filesystem restricted to runtime and volume arcum-seal: SEALED — ptrace and signal denial active arcum-broker: listening /run/broker.sock profile=production seal=sealed","unlock":0,"unlock_err":"OK state=KEY_HELD","attach":1,"pvm":1,"sigkill":1,"broker_alive":true}`. Errno 1 is `EPERM`. Host gate: `production_capable` false, `block_reason=bpf-lsm,apparmor,landlock,firecracker,jailer,btf`, `bpf_lsm_errno_name=ENOENT`.
- **Verdict:** PASS for the guest production broker: arm exited 0, unlock reached `KEY_HELD`, and root could not attach, read via `process_vm_readv`, or `SIGKILL` it. FAIL for this host: the gate still refuses and the seal cannot load. Not a Firecracker jail. Not a `GET` trace. Not a claim that the outer host is sealed.
- **Interpretation:** The protected pid in the daemon log is 85, the broker process the harness forked. Yama is in the LSM list; the earlier T-023 boot of this kernel had scope 0, and this boot did not change sysctl. The deny matches the armed BPF hook, not a global ptrace break (this boot did not attach a second pid). AppArmor is in the LSM list and the gate saw the securityfs directory. The daemon log does not record a profile load, so the ptrace deny is not attributed to AppArmor. The DEK is in the broker: `key_held=1` is the broker's own state after `UNLOCK`. No object `GET` was issued, so XMM during AES-NI was not observed. Attach failing is what stops that observation and stops T-021's injected `write`. The outer host can read this guest's RAM. `bpftool` was not present.
- **Residual risk / follow-up:** Repeat on a stock host kernel. Attempt `bpftool` program detach after arm and record whether the hooks survive. Run one `GET` only if attach fails first; do not single-step a sealed broker by disabling the hook. Kernel `force_sig` remains untested.
- **Evidence:** `tryouts/2026-11-17/guest-production.log`, `tryouts/2026-11-17/host-gate.json`

### T-026 — Non-destructive root-boundary evidence collector (2026-11-17)

- **Target:** ChatGPT sandbox, Linux kernel `6.18.57`, uid 0, container environment; ordinary `sleep` target, NOT Arcum broker.
- **Threat/action tested:** Read /proc/PID/maps and /proc/PID/environ; invalid-address process_vm_readv; signal-zero. No ptrace attach or destructive signal.
- **Method:** Local Python prototype of `scripts/audit-root-boundary.py`; target a live child `sleep` process, record JSON.
- **Expected result:** Unprotected target permits /proc reads. Invalid-address process_vm_readv can be inconclusive.
- **Observed result:** /proc maps and environ readable, signal-zero permitted; process_vm_readv returned ENOSYS (38). Prototype exited 1 (FAIL). The committed helper is a non-destructive revision of this prototype and was not independently executed after upload.
- **Verdict:** FAIL for ordinary target confidentiality. NOT RUN against a protected Arcum broker. NOT RUN for BPF LSM self-protection.
- **Interpretation:** Demonstrates the audit harness concept and unprotected-process baseline only; it does not establish a vulnerability in Arcum's sealed broker.
- **Residual risk / follow-up:** Run committed helper on stock supported host against both unprotected control and Arcum broker. Add controlled ptrace and bpftool detach testing separately.
- **Evidence:** Local sandbox prototype output, not committed as a repository test artifact. Reproduce with `python3 scripts/audit-root-boundary.py --pid PID --output audit.json`.

### T-027 — BPF pin inventory availability (2026-11-17)

- **Target:** ChatGPT sandbox, Linux 6.18.57, uid 0, container; not the T-025 Debian guest.
- **Threat/action tested:** Check whether Arcum's pinned BPF seal objects and bpftool are available for further adversarial experiments.
- **Method:** `ls -ld /sys/fs/bpf /sys/fs/bpf/arcum`, `command -v bpftool`, `uname -r`, `id -u`. Added `scripts/inventory-bpf-seal.py` to inventory pins without changing them.
- **Expected result:** The current sandbox may not expose an armed Arcum seal.
- **Observed result:** `/sys/fs/bpf` exists; `/sys/fs/bpf/arcum` does not exist (`No such file or directory`); `bpftool` is not on PATH; kernel `6.18.57`, uid `0`. The newly committed inventory script was NOT RUN in this cycle.
- **Verdict:** BLOCKED for BPF self-protection tests; PASS for collecting the listed environment facts only.
- **Interpretation:** No seal was available to attack. This says nothing about BPF tamper resistance on the Debian guest or stock VPS.
- **Residual risk / follow-up:** On a disposable sealed guest, run the inventory, then attempt controlled map writes, link detach, and pin removal while recording process survival and ptrace denial.
- **Evidence:** Commands and observations recorded in this entry; reproduce with `python3 scripts/inventory-bpf-seal.py`.

### T-028 — Freeze userspace BPF map mutation (2026-11-17)

- **Target:** ChatGPT container, kernel `6.18.57` x86_64, UID 0. No /dev/kvm or Arcum broker.
- **Threat/action tested:** Is a BPF array or hash map writable using `BPF_MAP_UPDATE_ELEM` after `BPF_MAP_FREEZE`?
- **Method:** Compile and run an independent C test with `gcc -Wall -Wextra -Werror -O2 -std=c11`; create disposable maps, initialize value 1, freeze, try writing value 2, check readback. Also verify the freeze command using the four-byte `map_fd` attribute form used in `src/seal.c`.
- **Expected result:** Post-freeze userspace writes return `EPERM`, original value persists.
- **Observed result:** Both array and hash succeeded in create/update/freeze, later update returned `-1/EPERM` (errno 1), readback preserved value 1. Four-byte BPF_MAP_FREEZE command also returned 0 and denied subsequent update. Exit 0 for each positive control.
- **Verdict:** PASS for syscall update denial and readback on disposable maps. NOT RUN on an armed broker.
- **Interpretation:** A frozen map is not immutable against privileged BPF programs. See T-029.
- **Residual risk / follow-up:** Test BPF program helper mutation and BPF link lifecycle.
- **Evidence:** `tryouts/2026-11-17/bpf-map-hardening-sandbox.log`; `tests/bpf-map-freeze.c` (new regression source).

### T-029 — BPF program modifies frozen map (2026-11-17)

- **Target:** Same Linux 6.18.57 container, UID 0. Disposable array and hash maps.
- **Threat/action tested:** Can a root-loaded BPF program invoke `bpf_map_update_elem` after the map is frozen?
- **Method:** Load a socket-filter BPF program referencing the test map; initialize to 1, freeze, confirm syscall update yields EPERM; execute program with `BPF_PROG_TEST_RUN` and read map.
- **Expected result:** From kernel documentation, BPF-program writes can still modify frozen map state.
- **Observed result:** `BPF_PROG_TEST_RUN` returned 0 and changed frozen map from 1 to 0 for both map types; syscall writes remained denied.
- **Verdict:** FAIL for freeze-only protection against privileged BPF writes; PASS for adversarial reproduction.
- **Interpretation:** Freezing alone cannot secure Arcum's seal when host root can load a BPF mutator.
- **Residual risk / follow-up:** Prevent BPF program-side write at map creation and then freeze. Done on disposable maps in T-030.
- **Evidence:** `tryouts/2026-11-17/bpf-map-hardening-sandbox.log`; `tests/bpf-mutator-regression.c`.

### T-030 — BPF_F_RDONLY_PROG plus freeze (2026-11-17)

- **Target:** Same Linux 6.18.57 container, UID 0. Disposable array and hash maps, NOT the production LSM links.
- **Threat/action tested:** Can a new BPF program mutate a map created with `BPF_F_RDONLY_PROG`, and can userspace mutate it after freeze?
- **Method:** Set map flag `BPF_F_RDONLY_PROG`, initialize value 1, try loading the same BPF mutator as T-029, freeze, attempt syscall update, readback.
- **Expected result:** Kernel verifier rejects helper writes for the readonly-program map; syscall updates fail after freeze.
- **Observed result:** On both map types, BPF program load failed errno 13 (EACCES) with verifier `write into map forbidden`; after freeze, syscall update returned EPERM and value remained 1. Four test cases, including both positive controls, exited 0.
- **Verdict:** PASS for the two combined controls on disposable maps. NOT RUN for the updated production LSM broker.
- **Interpretation:** The combination prevents these two demonstrated map-value update methods. It is not a solution for BPF link detach.
- **Residual risk / follow-up:** Run `arcum_seal_arm` inside a stock supported kernel with BPF LSM, confirm freeze on live maps, then attempt privileged link detach and unpin.
- **Evidence:** `tryouts/2026-11-17/bpf-map-hardening-sandbox.log`; `tests/bpf-mutator-regression.c`, `src/seal.c`.

### T-031 — Readonly BPF program still reads frozen policy map (2026-11-17)

- **Target:** Linux 6.18.57 container, UID 0. Disposable `BPF_F_RDONLY_PROG` array map.
- **Threat/action tested:** Does the combined control interfere with the LSM-style BPF lookup of the sealed flag?
- **Method:** Load a socket-filter read-only program using `bpf_map_lookup_elem` that returns 7 if map value is 1; initialize to 1, freeze, run with `BPF_PROG_TEST_RUN`.
- **Expected result:** Program still reads the flag while write operations are constrained.
- **Observed result:** Program load 0, syscall init 0, freeze 0, test run 0, return value 7. Exit 0.
- **Verdict:** PASS for BPF socket-filter lookup on the disposable map. NOT RUN for `bpf_lsm_ptrace_access_check`.
- **Interpretation:** Read-only access remains possible for this program type on this kernel. LSM verifier and attachment require separate testing.
- **Residual risk / follow-up:** Repeat the full LSM broker seal tests using the modified `src/seal.c`.
- **Evidence:** `tryouts/2026-11-17/bpf-map-hardening-sandbox.log`; production selfcheck source `src/seal.c`.

### T-032 — GitHub Actions Ubuntu build matrix attempt (2026-11-17)

- **Target:** GitHub-hosted `ubuntu-22.04` and `ubuntu-24.04` workflow matrix for the private Arcum Zero repository, commit `46c1b40`.
- **Threat/action tested:** Whether the new build workflow can compile the repository and execute disposable BPF regression probes on hosted runners.
- **Method:** Added `.github/workflows/bpf-regression.yml` and observed pull-request workflow run 44153025992 using GitHub's Actions API.
- **Expected result:** Runner starts checkout and build; BPF probes report PASS, FAIL or BLOCKED.
- **Observed result:** Run 44153025992 completed `failure` in approximately three seconds. Both jobs have `runner_name=""`, `steps=[]`, status completed/failure. Log-download endpoint returned `BlobNotFound`. No compilation or BPF test step was executed.
- **Verdict:** BLOCKED for automated compilation/regression; NOT RUN for actual build and BPF probes. No inference about C code correctness.
- **Interpretation:** This is a runner-allocation/infrastructure failure or other pre-execution Actions failure. The available API evidence does not identify the root cause.
- **Residual risk / follow-up:** Resolve GitHub Actions availability, billing/usage or workflow eligibility and rerun on real runners. Continue manual disposable-map probes in the meantime.
- **Evidence:** [GitHub Actions run 44153025992](https://github.com/TEST11R/arcum-zero/actions/runs/44153025992); associated jobs 134286183162 and 134286183721.

### T-033 — Root BPF link-by-ID capability and disposable detach harness (2026-11-17)

- **Target:** ChatGPT container, Linux 6.18.57 x86_64, UID 0, no /dev/kvm, no /sys/kernel/btf/vmlinux. Not a stock Ubuntu/Debian guest.
- **Threat/action tested:** Whether a separate UID-0 process can obtain an existing BPF link by ID, and whether the existing disposable seal harness can safely target only a link it created.
- **Method:** Compile a standalone C probe with `linux/bpf.h`, `gcc -Wall -Wextra -Werror -std=c11 -O2`; call `BPF_LINK_GET_NEXT_ID` and `BPF_LINK_GET_FD_BY_ID` for link ID zero. Compile and run a second isolated fork/pipe test representing the root child of `src/seal_try.c`. Implement a destructive, PID-1-only opt-in `arcum.link_detach_test=1` that uses `BPF_OBJ_GET_INFO_BY_FD` on the test's own ptrace link, then a separate root child with no inherited BPF descriptors attempts `BPF_LINK_GET_FD_BY_ID` / `BPF_LINK_DETACH` against that exact owned ID; recheck ptrace.
- **Expected result:** This container may deny link-ID APIs. A capable throwaway guest may allow a root child to retrieve and detach its own link; such an outcome is a security FAIL.
- **Observed result:** Read-only link enumeration `-1/EPERM`, invalid link ID acquisition `-1/EPERM`. The fork/pipe attack test compiled and ran: `compile_and_fork=0 getfd_errno=1 detach_errno=0 acquired=0 detached=0`. No existing link was retrieved, detached, or modified. The changed `arcum-seal-try` has not been executed in a BPF LSM capable guest.
- **Verdict:** PASS for standalone compilation and child IPC path only. BLOCKED for link acquisition/detachment in this sandbox. NOT RUN for actual protected-hook detachment and broker-level post-root resistance.
- **Interpretation:** UID 0 inside this container is not equivalent to unrestricted host-root CAP_BPF. No post-arm LSM link permanence follows from this result.
- **Cause / cure:** Missing exposed BTF and KVM; the kernel's link-ID APIs return EPERM here. Reuse T-023/T-024 capable guest and the new explicit kernel command-line opt-in, then capture the separate `LINK-DETACH` record.
- **Residual risk / follow-up:** `BPF_LINK_DETACH`, pin removal, link replacement, and other root privilege pathways remain unresolved. A successful root ptrace after detachment is a hard security FAIL.
- **Evidence:** `tryouts/2026-11-17/host-bpf-link-capability.log`, `src/seal_try.c`, `src/seal.c`, `docs/ARMING.md`.

### T-034 — Production AppArmor enforced-state gate (2026-11-17)

- **Target:** Source-code change on branch; ChatGPT Linux 6.18.57 container for capability inspection; original Debian 6.1 T-025 guest NOT rerun.
- **Threat/action tested:** Could production proceed to key release when AppArmor exists on the kernel but the broker's actual profile never loads or applies?
- **Method:** Inspect existing `src/broker.c` and `src/apparmor.c`. Replace unchecked loader/application results with mandatory failure, and read back `/proc/self/attr/current` after transition to require named profile in enforce mode. Add `apparmor_current` and `apparmor_enforce` to `src/guest_boot.c` results.
- **Expected result:** Production should not advertise the protected state or proceed to key release without verified AppArmor enforcement.
- **Observed result:** Code changes committed. The sandbox's `/proc/self/attr/current` returned `kernel` (not an enforcing `arcum-broker` profile), and `/sys/kernel/security/lsm` was absent. No live production broker/AppArmor transition was executed in this environment; no full checkout compilation occurred. Prior T-025 guest log did not show an AppArmor profile load.
- **Verdict:** IMPLEMENTED (code); NOT RUN for production runtime enforcement and regression. No PASS for full integration.
- **Interpretation:** Fixes an unchecked return-value security defect in source, subject to actual supported-kernel validation. The old Debian minimal initrd may now correctly refuse production until its AppArmor userspace/profile setup is provided.
- **Cause / cure:** Presence of AppArmor securityfs was incorrectly treated as sufficient for production. Explicitly check loader, transition and enforcing state, then test on AppArmor-capable distro.
- **Residual risk / follow-up:** Verify profile syntax and path on Ubuntu 22.04/24.04 and Debian 12; no claim that the AppArmor rule by itself restricts an unrelated unconfined host root.
- **Evidence:** `src/broker.c`, `src/apparmor.c`, `src/guest_boot.c`, `docs/ARMING.md`. Sandbox observations recorded in this entry.

### T-035 — Production local RPC policy and owner-channel blocker (2026-11-17)

- **Target:** ChatGPT Linux 6.18.57 x86_64 container, UID 0, gcc Debian 14.2.0; no /dev/kvm or complete repository checkout. The code implementation is on the engineering branch, but the broker itself was not run here.
- **Threat/action tested:** Whether a post-arm host root could ask an unlocked local broker for plaintext `GET`, submit unauthorized `PUT`, or manipulate the session key served to the owner; whether the new policy denies those operations in production.
- **Method:** Inspect `src/broker.c`, `src/owner.c` and `src/rpc_policy.c`. Verify that GET/PUT and initial SESSION do not independently authenticate host-root clients or the broker. Implement `arcum_rpc_command_allowed(profile,command)`, require this guard at the start of every handler request, and block production `arm`/`daemon` through an explicit readiness function returning 0 until an authenticated owner channel exists. Compile/test an isolated C copy of this pure policy function and regression logic on the local sandbox; add `tests/rpc-policy-test.c` to the Makefile and `make test`.
- **Expected result:** Production GET/PUT/UNLOCK denied, production key release not enabled; lab behavior unchanged; invalid/unknown profiles fail closed.
- **Observed result:** `gcc -Wall -Wextra -Werror -O2 -std=c11` compiled the isolated policy/test sources; test exited 0 with `PASS rpc policy: production denies GET/PUT/UNLOCK, lab compatible, unknown profiles fail closed`. Null profile/command and production readiness false also checked. The revised broker has not been compiled or run on this container. The root socket GET attack and forged SESSION MITM were **not** performed against a live broker in this cycle; they are source-code findings requiring independent adversarial reproduction.
- **Verdict:** PASS for isolated authorization policy function and test logic. IMPLEMENTED in repository code. NOT RUN for full broker integration and actual post-arm socket exploitation. Production is deliberately BLOCKED for real key release until authenticated channel exists.
- **Interpretation:** This closes the exposed local plaintext/mutation interface in the code path and disables production arming, but does not yet deliver a usable secure channel or production system. Past T-025 is an earlier revision's guest experiment, not evidence that this version can reach KEY_HELD in production.
- **Cause / cure:** AF_UNIX mode 0600 does not authenticate against post-arm host root. Owner verifying a measurement without first authenticating the broker-held session key does not prevent a fake endpoint from substituting its public key. Implement pre-pinned broker software identity, signed challenge/session transcript, transcript-bound X25519/HKDF keys, AEAD both ways, and replay defense. Do not enable readiness without full adversarial tests.
- **Residual risk / follow-up:** Lab still exposes original RPC intentionally for testing. Separate root BPF link-detach and policy replacement remain unresolved. Full repo build/test on supported kernels remains NOT RUN in this sandbox.
- **Evidence:** `src/rpc_policy.c`, `src/broker.c`, `tests/rpc-policy-test.c`, `tryouts/2026-11-17/host-rpc-and-apparmor-regression.log`.

### T-036 — Offline AppArmor parser and unsafe fallback removal (2026-11-17)

- **Target:** ChatGPT Linux 6.18.57 container, AppArmor parser version 4.1.0; AppArmor kernel policy loader unavailable. Not a stock supported Ubuntu/Debian host test.
- **Threat/action tested:** Is the existing Arcum profile syntactically valid to a real AppArmor parser, and can production mistakenly treat raw plaintext profile writes to securityfs/.load as a successful policy installation?
- **Method:** Copy exact `enforcement/apparmor/arcum-broker` content into the sandbox and invoke `apparmor_parser -Q -K` (syntax compile without kernel load). Execute an offline shell-check copy. Remove `src/apparmor.c` fallback that wrote plaintext source to `.load`, which expects compiled policy.
- **Expected result:** AppArmor profile parses offline or reports a real syntax failure; no host kernel enforcement claim. Production loader only accepts a real parser and confirms enforced profile through `/proc/self/attr/current`.
- **Observed result:** Parser printed `Cache read/write disabled: interface file missing. (Kernel needs AppArmor 2.4 compatibility patch.)` but exited 0. The offline helper printed `PASS AppArmor profile compiles offline (not an enforcement test)`. The actual loader, broker, and kernel profile application were not executed.
- **Verdict:** PASS for profile parsing on AppArmor 4.1.0 userspace only; NOT RUN for kernel policy loading or production enforcement. Source fallback removal IMPLEMENTED.
- **Interpretation:** No evidence that the profile denies host-root ptrace. The previous T-025 guest never confirmed profile loading, and the new production owner-channel stop gate now prevents production arming regardless.
- **Cause / cure:** `apparmor_parser` produces kernel-compatible compiled policy; copying textual source directly into securityfs/.load is not valid policy loading. Fail closed if the parser fails, then independently read back enforce status.
- **Residual risk / follow-up:** Repeat parser and enforcement on Ubuntu 22.04/24.04 and Debian 12, verify real profile transitions and policy teardown resistance. The parser version in the sandbox does not prove compatibility on older distributions.
- **Evidence:** `tests/check-apparmor-profile.sh`, `src/apparmor.c`, `tryouts/2026-11-17/host-rpc-and-apparmor-regression.log`.

### T-037 — Canonical broker session hello and owner challenge (2026-11-17)

- **Target:** ChatGPT sandbox Linux 6.18.57, x86_64 UID 0, GCC 14.2.0; no /dev/kvm or exposed BTF.
- **Threat/action tested:** Could malformed, ambiguous or modified owner challenge / broker ephemeral key strings result in a valid canonical transcript? Does a challenge change alter its exact signed bytes?
- **Method:** Implement `arcum_owner_hello_transcript` in `src/owner_channel.c` binding protocol version, role, fixed 64-hex-byte identity key, expected measurement, owner challenge and ephemeral session key. Compile and run an isolated C replica and test with `gcc -std=c11 -Wall -Wextra -Werror -O2`. Add `tests/owner-channel-test.c` into `make` and `make test`.
- **Expected result:** Deterministic transcript with distinct challenge, strict lowercase 64-character hex field validation; reject null, short buffer, uppercase, malformed session key.
- **Observed result:** Local isolated test printed `PASS channel transcript deterministic challenge bound canonical hex validated`, exit 0. The exact repository checkout was not compiled or run here; this was an isolated source-function test.
- **Verdict:** PASS for canonicalization logic only. NOT RUN for cryptographic signatures, broker private identity storage, pinned-key verification, encrypted RPC, and root MITM.
- **Interpretation:** A canonical signed transcript format is groundwork for authenticated software-only ownership. The function is not called by the broker or owner yet and does not authorize production.
- **Residual risk / follow-up:** Implement software broker identity pinned in a trusted pre-arming phase, signature generation/verification, mutually authenticated X25519/HKDF and AEAD RPC, response confidentiality, replay and reflection tests. Production channel readiness must remain false.
- **Evidence:** `src/owner_channel.c`, `tests/owner-channel-test.c`, `tryouts/2026-11-17/host-channel-transcript-test.log`.

### T-038 — Broker pinned-key Ed25519 signed hello (2026-11-17)

- **Target:** ChatGPT sandbox Linux 6.18.57, x86_64, UID 0, GCC 14.2.0, OpenSSL 3.5.5; not a KVM guest or production broker.
- **Threat/action:** Root substitutes the broker identity, session public key, measurement, signed challenge, or signature in the owner's view.
- **Method:** Use the `arcum_owner_hello_sign` / `verify` API's signature-bound canonical transcript; compile an isolated C replica with OpenSSL EVP Ed25519 and run positive and negative identity/key/challenge/measurement/signature tests.
- **Expected:** Correct pre-pinned identity verifies. Forged identity, changed ephemeral, stale challenge and altered measurement/signature are rejected.
- **Observed:** `PASS pinned identity signature; reject forged identity, replayed challenge, substituted key, measurement and signature`; exit 0, compiled `gcc -Wall -Wextra -Werror -O2 -std=c11`.
- **Verdict:** PASS for isolated signed transcript. NOT RUN for actual provisioned broker identity, owner pinning or socket MITM.
- **Limit:** A key acquired for the first time from the same untrusted socket is **not** pre-pinned. Real provisioning, protected broker private-key lifetime, and boot/restart trust remain unresolved.
- **Evidence:** `src/owner_channel.c`, `tests/owner-channel-test.c`, `tryouts/2026-11-17/isolated-owner-channel-crypto-tests.log`.

### T-039 — Directional AEAD, counters and wire tamper (2026-11-17)

- **Target:** Same Linux 6.18.57 container, GCC 14.2.0, OpenSSL 3.5.5; isolated C replica with OpenSSL-compatible SHA256/HKDF/AES-256-GCM shims; not the full Arcum build.
- **Threat/action:** Root reads or changes ciphertext, flips header/tag bytes, reflects requests as responses, replays frames, changes transcript, skips sequence values or causes nonce overflow.
- **Method:** `src/channel_frame.c` derives separate owner-to-broker and broker-to-owner keys from X25519 shared secret and the authenticated transcript hash. Frame header `type(1)|sequence(8)|length(4)` is authenticated with GCM; nonce derives from direction and counter; unsigned 64-bit counters advance only after valid frames. Tests cover both directions, modified ciphertext/tag, length, replay/out-of-order, wrong shared secret/transcript, counter saturation, output wiping and zero-length frames. One full single-byte flip of each frame byte is attempted. Run with `-fsanitize=undefined`.
- **Expected:** AEAD confidentiality/integrity and strict order, no counter advancement on rejected frames, no unauthenticated plaintext left in output.
- **Observed:** `PASS channel frames: AEAD, direction separation, tamper/replay, zeroization`; exit 0 with and without UBSan; `PASS 54 single-byte mutations rejected, empty frame authenticated`; exit 0. UBSan gave no diagnostics.
- **Verdict:** PASS for isolated AEAD framing logic. NOT RUN for actual socket transport, full GitHub checkout build, protected broker secret memory or production replay resistance.
- **Cause/cure:** Legacy broker returned plaintext `GET` and unauthenticated `PUT`. This module offers an encrypted framing primitive but **is not yet called by broker/owner**. No production claim follows.
- **Evidence:** `src/channel_frame.c`, `tests/channel-frame-test.c`, `tryouts/2026-11-17/isolated-owner-channel-crypto-tests.log`.

### T-040 — Owner-signed mutual-auth authorization (2026-11-17)

- **Target:** Same isolated Linux 6.18.57 container, OpenSSL EVP Ed25519 shim; no network or live owner/broker.
- **Threat/action:** An attacker forges owner authorization or substitutes either X25519 ephemeral, pinned identity, challenge or expected measurement.
- **Method:** Add `src/owner_auth.c` owner Ed25519 signature over canonical role-separated transcript containing both owner/broker Ed25519 identity keys, expected measurement, challenge and both ephemeral X25519 keys; verify against the volume-pinned owner public key (in a real integration). Compile standalone replicas and test negative tampering.
- **Observed:** `PASS owner mutual authentication proof (isolated)`; exit 0. Forged owner identity, switched broker identity, altered challenge, measurement, both ephemerals, signature rejected.
- **Verdict:** PASS for isolated signed authorization proof. NOT RUN for broker integration or provisioned identities.
- **Residual:** Owner must verify the broker-signed proof *first*; a forged identity or compromised kernel remains beyond these primitives. Signature replay must be blocked by fresh challenges and session lifetimes in the eventual IPC.
- **Evidence:** `src/owner_auth.c`, `tests/owner-auth-test.c`, `tryouts/2026-11-17/isolated-owner-channel-crypto-tests.log`.

### T-041 — Combined authenticated owner–broker exchange (2026-11-17)

- **Target:** ChatGPT Linux 6.18.57 container, GCC 14.2.0, OpenSSL 3.5.5; isolated source-equivalent test harness, NOT the complete Arcum repository.
- **Threat/action:** Can both sides authenticate each other with pinned Ed25519 keys, derive equal X25519 secrets, exchange encrypted requests/responses and reject a substituted broker ephemeral and replay?
- **Method:** Generate two Ed25519 identity pairs and two X25519 ephemeral pairs. Owner checks signed broker hello; broker checks signed owner authorization over both ephemerals and pinned identities; both derive X25519 shared secret, directional transcript-bound AEAD keys; exchange encrypted `GET` and response. Attempt fake broker ephemeral, changed owner signature transcript, and repeated request.
- **Observed:** `PASS full isolated authenticated-channel exchange`; exit 0. Shared secrets matched, request and response round-tripped; fake key and replay were rejected.
- **Verdict:** PASS for isolated combined cryptographic algorithm and simulated channel. **NOT RUN** for connected owner/broker executables, actual AF_UNIX MITM, pinned identity provisioning, live broker integration, host-root detachment or stock VPS kernel.
- **Interpretation:** This is an executable cryptographic integration prototype, not a deployable Arcum Zero production channel. `arcum_production_owner_channel_ready()` remains false.
- **Evidence:** `tests/handshake-simulation.c`, `tryouts/2026-11-17/isolated-owner-channel-crypto-tests.log`.

### T-042 — Default deny for all production legacy RPC commands (2026-11-17)

- **Target:** ChatGPT sandbox Linux 6.18.57 x86_64, GCC 14.2.0, UID 0, isolated local C replica of the repo's pure `src/rpc_policy.c` function; not the full broker.
- **Threat/action:** A future developer adds a new legacy command or attacker invokes `SESSION`, `ZERO`, `STATUS`, or an unknown verb to bypass a production blacklist that previously mentioned only `GET`/`PUT`/`UNLOCK`.
- **Method:** Replace production blacklist with a default-deny rule for **every** command. Retain lab-only behavior for existing tests. Extend `tests/rpc-policy-test.c` to check eight known/unknown commands. Compile a local C replica of the policy and test with `gcc -Wall -Wextra -Werror -O2 -std=c11`, execute it.
- **Expected:** No production legacy command is permitted, including unknown verbs; lab remains enabled solely for test compatibility; null and unknown profiles denied.
- **Observed:** `PASS strict production RPC default deny (8 verbs), lab preserved`, exit 0. Repository code updated and standalone algorithm checked. The actual production broker binary/AF_UNIX socket and `make test` have NOT been run.
- **Verdict:** PASS for isolated pure default-deny policy logic, IMPLEMENTED source change; NOT RUN for full production broker build and socket regression.
- **Interpretation:** Closes the particular legacy-command allowlist omission in source. Does not create a production channel; `arcum_production_owner_channel_ready()` still returns false and production arming remains disabled.
- **Cause / cure:** A blacklist could miss commands that reveal or modify internal state. Future authenticated commands must use a separate authenticated dispatch and encrypt responses; never enable plaintext legacy commands in production.
- **Evidence:** `src/rpc_policy.c`, `tests/rpc-policy-test.c`, `tryouts/2026-11-17/strict-production-rpc-policy.log`.

### T-043 — Portable cryptographic regression target and Ubuntu CI wiring (2026-11-17)

- **Target:** GitHub repository engineering branch, `Makefile` and Ubuntu 22.04/24.04 GitHub Actions workflow; current sandbox has no checked-out private repo tree or runner access.
- **Threat/action:** Existing `make test` requires privileged KVM/BPF/kernel features before cryptographic regressions can run. A broken CI runner prevents verifying newly committed signed-handshake/AEAD code on supported distributions.
- **Method:** Add `make test-portable` that builds and runs five repo targets: `arcum-rpc-policy-test`, `arcum-owner-channel-test`, `arcum-owner-auth-test`, `arcum-channel-frame-test`, `arcum-handshake-simulation`. Extend `.github/workflows/bpf-regression.yml` to run it on Ubuntu 22.04 and 24.04 before disposable BPF map probes, saving `evidence/portable-tests.log` as an artifact.
- **Expected:** Test target runs without `/dev/kvm`, CAP_BPF or root, and CI provides actual compiler/crypto output when runner starts.
- **Observed:** Source/build workflow changes committed. No complete repository build/portable suite run has occurred in the ChatGPT container. A GitHub run was not confirmed for this revision; historical run 44153025992 failed before runner/steps. Isolated local C crypto tests passed separately as T-038–T-042.
- **Verdict:** IMPLEMENTED configuration, NOT RUN for full repo suite and both Ubuntu CI jobs. Do not treat previous isolated tests as a passing CI build.
- **Cause/cure:** Split unprivileged algorithm regressions from privileged kernel tests. Resolve private-repository Actions runner availability/billing/settings for actual Ubuntu verification, then run full `make test` on KVM BPF-LSM capable supported host.
- **Residual risk / follow-up:** Clang/GCC build compatibility, portable test outcomes on Ubuntu releases and stock Debian 12 remain unverified until real runners run; production remains disabled.
- **Evidence:** `Makefile`, `tests/run-tests.sh`, `.github/workflows/bpf-regression.yml`, `docs/ARMING.md`; [previous blocked GitHub run 44153025992](https://github.com/TEST11R/arcum-zero/actions/runs/44153025992).

### T-044 — Real AF_UNIX encrypted frame I/O and error handling (2026-11-17)

- **Target:** ChatGPT sandbox Linux 6.18.57 x86_64, UID 0, GCC 14.2.0, OpenSSL 3.5.5, actual `socketpair(AF_UNIX,SOCK_STREAM)` file descriptors. Not the complete private GitHub checkout or production broker.
- **Threat/action:** Can a local adversary cause plaintext leakage, invalid frame boundaries, truncation, unbounded memory allocation or replay-prone state reuse by tampering with a socket stream?
- **Method:** Implement `src/channel_socket.c` as exact-read/write transport for the previously tested binary AEAD frame format. Use a bounded network-order length from the authenticated frame header; read exactly one frame; reject unexpected EOF, oversize and tag failure; wipe channel state on failure so callers must close and never reuse keys after partial transport. Add `tests/channel-socket-test.c` to portable and full Makefile test suites. Build and run a source-equivalent C replica linked to OpenSSL EVP shims with `gcc -Wall -Wextra -Werror -O1 -g -fsanitize=undefined -fno-omit-frame-pointer -std=c11`.
- **Expected:** Two-way encrypted data and zero-length frame accepted; partial writes reassembled; truncation, too-large claimed length and GCM tag modification rejected with session invalidation.
- **Observed:** `PASS authenticated AF_UNIX frame transport: two-way, partial, truncated, oversized, tampered`, exit 0. UBSan reported no undefined behavior. Real kernel AF_UNIX socketpairs were used in the isolated test.
- **Verdict:** PASS for the tested isolated Unix-socket transport primitive. NOT RUN for actual broker/owner integration, pinned identity provisioning, root MITM, complete GitHub build or stock Ubuntu/Debian host.
- **Interpretation:** This is a reusable data-path primitive, not a running Arcum secure RPC server. Production legacy handlers are still denied and production channel readiness remains false.
- **Failure cure / residual:** Any partial stream failure destroys channel state. The caller must close FD and establish a fresh authenticated session with fresh X25519 ephemerals; otherwise replay/nonce safety cannot be claimed. Root policy management and key storage remain untested.
- **Evidence:** `src/channel_socket.c`, `tests/channel-socket-test.c`, `tryouts/2026-11-17/isolated-af-unix-channel-transport.log`.

### T-045 — Two-process signed owner–broker socket handshake (2026-11-17)

- **Target:** ChatGPT Linux sandbox 6.18.57 x86_64, UID 0, GCC 14.2.0 and OpenSSL 3.5.5; two forked processes sharing only an AF_UNIX socketpair. No production broker, /dev/kvm or BPF LSM.
- **Threat/action tested:** Can a fake broker identity, incorrect owner identity, or wrong expected measurement complete authentication and receive encrypted commands?
- **Method:** Implement `arcum_handshake_owner/broker` in `src/secure_handshake.c` with fresh owner challenge, broker Ed25519 signed hello, owner Ed25519 authorization binding both ephemerals and pinned identities, X25519 shared secret and transcript-bound AES-GCM keys. Require encrypted BROKER-READY / OWNER-READY / BROKER-ACCEPT confirmation before returning. Compile source-equivalent components with EVP shims under GCC and UBSan; run a forked socketpair test including encrypted request/reply and three negative controls.
- **Expected:** Correct pins + measurement produce encrypted session; wrong pin or measurement fail.
- **Observed:** `PASS forked authenticated AF_UNIX handshake and negative identity/measurement tests`, exit 0. Corrected an initial test-only expected string length mismatch (12 vs actual 13 bytes), then passed. The final confirmed source SHA is `6fb6d5b911138a97a05539fb174de84411e20eef`.
- **Verdict:** PASS for the actual tested two-process handshake using local crypto shims, NOT RUN for integrated production broker/owner or hostile-root attack against a live seal.
- **Residual:** A broker identity received for the first time after root becomes adversarial is not trustworthy. This test initially generated keys before fork; T-047 removes that shortcut.
- **Evidence:** `src/secure_handshake.c`, `tests/secure-handshake-test.c`, `tryouts/2026-11-17/forked-secure-handshake-test.log`.

### T-046 — Broker identity private key in secretmem, FD closed (2026-11-17)

- **Target:** ChatGPT Linux 6.18.57 container, UID 0, secretmem syscall 447 available, GCC 14.2.0, OpenSSL 3.5.5.
- **Threat/action tested:** Can a broker generate a software Ed25519 identity without leaving its private seed in a persistent file or stealable `memfd_secret` descriptor?
- **Method:** Add `src/broker_identity.c` ephemeral identity API. Disable dumpability and core size, allocate 4096-byte `memfd_secret`, immediately close descriptor after mmap, generate Ed25519 identity and copy seed to secret page, wipe temporary key. Test live FD count before/after, sign and verify message, alter signature, refuse second generation on initialized object, and destroy mapping. Build/run source-equivalent code with GCC UBSan and EVP shims.
- **Expected:** No new open FD, valid signature, mutated signature rejected, no core dump, identity key wiped/unmapped on destroy.
- **Observed:** `PASS ephemeral broker identity in secretmem with FD closed, non-dumpable and signing`; exit 0, UBSan no diagnostics. Exact source Git blob SHA matches local compiled code `1c9c4c677b6b7ef84cbb6819d6d4c00597a67562`.
- **Verdict:** PASS for ephemeral secretmem custody and signing in local sandbox; NOT RUN under a loaded/armed broker BPF LSM and NOT proof of root resistance. Installer/key custody not integrated with daemon.
- **Interpretation:** The private seed is never intentionally written to disk, but cryptographic signing libraries may temporarily hold sensitive data in process memory, so outward root ptrace defenses remain mandatory.
- **Evidence:** `src/broker_identity.c`, `tests/broker-identity-test.c`, `tryouts/2026-11-17/identity-enrollment-and-relay-evidence.log`.

### T-047 — Pre-arming public-key pin enrollment and authenticated channel (2026-11-17)

- **Target:** Same Linux 6.18.57, real `AF_UNIX SOCK_STREAM`, two processes generating Ed25519 keys **after fork**; protected broker key in secretmem.
- **Threat/action tested:** Can mutually pinned identities be established before a later hostile-root phase without either party inheriting the other's private key?
- **Method:** Child broker generates ephemeral Ed25519 identity in `memfd_secret`, sends only public key over a trusted pre-arm pipe; parent owner separately generates owner key and sends its public pin over another trusted pipe. Run mutual-auth handshake on an independent socketpair and exchange encrypted HELLO/READY! frames. Use GCC/UBSan OpenSSL-backed local components.
- **Expected:** Neither process inherits the other's private identity; pinned signatures validate; encrypted payload succeeds.
- **Observed:** `PASS enrolled secretmem broker identity and authenticated AF_UNIX channel across separate key-generating processes`, exit 0; no UBSan diagnostics.
- **Verdict:** PASS for this simulated trusted-enrollment / encrypted message path, NOT RUN for actual broker-to-remote-owner enrollment, protected BPF-LSM arm, production restart or on-disk pin lifecycle.
- **Interpretation:** Pipes represent a trusted pre-arming exchange ONLY. No persistently trusted broker identity is supplied yet to the real `arcum-owner` CLI; production remains disabled.
- **Evidence:** `tests/enrolled-handshake-test.c`, `src/broker_identity.c`, `tryouts/2026-11-17/identity-enrollment-and-relay-evidence.log`.

### T-048 — Active AF_UNIX relay handshake substitution attacks (2026-11-17)

- **Target:** Same Linux 6.18.57 sandbox, forked owner, broker and active relay with two actual AF_UNIX socketpairs; GCC UBSan/EVP standalone replicas.
- **Threat/action tested:** Active attacker flips signed ephemeral key, challenges or authorization signature in transit.
- **Method:** Relay forwards fixed-sized handshake messages while modifying one field per run: broker X25519 ephemeral, owner challenge or owner Ed25519 authorization signature. Both sides are required to reject completion, rather than accepting partial proof.
- **Expected:** No altered transcript can complete authenticated session without forging Ed25519 signatures.
- **Observed:** `PASS active AF_UNIX relay rejects broker key, challenge and owner signature substitution`, exit 0; no UBSan diagnostics. All three attack variants caused both peers to reject the handshake.
- **Verdict:** PASS for these three attempted active relay manipulations only. NOT RUN against production broker or host root with BPF control.
- **Interpretation:** Authenticated protocol protects the tested wire substitutions; it does not prevent root from detaching an LSM or inspecting compromised process memory.
- **Evidence:** `tests/handshake-mitm-test.c`, `src/secure_handshake.c`, `tryouts/2026-11-17/identity-enrollment-and-relay-evidence.log`.

### T-049 — Runnerless GitHub Actions failure and CI trigger containment (2026-11-17)

- **Target:** Private GitHub Actions workflow `.github/workflows/bpf-regression.yml`, Ubuntu 22.04 and Ubuntu 24.04 matrix on the draft engineering PR.
- **Threat/action tested:** Determine whether latest CI failures contain C compile/test evidence, and prevent repeated meaningless runs on every draft-PR commit.
- **Method:** Read GitHub Actions run jobs API for [run 44170435796](https://github.com/TEST11R/arcum-zero/actions/runs/44170435796); inspect job `runner_id`, `runner_name`, timestamps and steps. Change draft PR triggers from every synchronization to `ready_for_review` / `reopened` only; retain manual `workflow_dispatch` and push to `main`.
- **Expected:** If a runner starts, checkout/build/test steps appear; if none starts, no code compilation is implied.
- **Observed:** Both jobs completed failure within ~3 seconds, `runner_id=0`, empty runner names and `steps=[]`. No build/pytest/BPF test was performed. New workflow trigger configuration committed but **NOT RUN** after this change as a complete CI build.
- **Verdict:** BLOCKED for hosted Ubuntu compilation and full test validation. PASS for inspection of the job metadata only. IMPLEMENTED trigger containment; no claim that it fixes runner allocation.
- **Cause / cure:** Exact runner allocation failure reason is unknown from accessible API responses. Review private repository Actions account/billing/permission settings and runner availability; use an allowed runner or local supported VPS to execute `make test-portable` and `make test`.
- **Residual risk / follow-up:** Hosted CI remains unverified. Do not merge security changes merely because standalone OpenSSL shim tests passed.
- **Evidence:** `.github/workflows/bpf-regression.yml`; [run 44170435796](https://github.com/TEST11R/arcum-zero/actions/runs/44170435796).

### T-050 — Actual source-level broker-test and owner CLI authenticated STATUS integration (2026-11-17)

- **Target:** GitHub engineering branch `src/broker.c`, `src/owner.c`, `src/owner_auth_client.c`, Makefile and legacy integration shell test. The current sandbox does not contain a full private GitHub checkout or a live production BPF-LSM-capable broker.
- **Threat/action tested:** Source implementation of a signed, encrypted client/server exchange in actual Arcum CLI and broker-test executables, while ensuring the production binary and legacy key release remain closed.
- **Method:** Gate new server path behind `ARCUM_TEST_HOOKS` and `--profile lab --auth-test`; broker generates an ephemeral secretmem Ed25519 identity, publishes a public test enrollment pin, authenticates owner against the volume owner pubkey and local measurement, decrypts only STATUS, encrypts response. Owner `auth-status` takes explicit pre-pinned broker pubkey and expected measurement, signs handshake, encrypts status, verifies response. Add positive/negative/retry test to `tests/run-tests.sh`; link dependencies into the actual `arcum-broker-test` and `arcum-owner` targets. No GET/PUT/UNLOCK enabled.
- **Expected:** Normal signed test-only lab STATUS succeeds; wrong pin or measurement fails; broker continues accepting legitimate connections; production remains fail-closed.
- **Observed:** Source changes and integration harness committed. **The complete actual broker and owner executables were NOT built or run in this sandbox**. Private GitHub Actions Ubuntu jobs still fail pre-runner and provide no compiler evidence. Owner-client standalone equivalent test T-051 passed separately.
- **Verdict:** IMPLEMENTED, NOT RUN for actual binary integrated behavior and production kernel enforcement. Not a security PASS for host root.
- **Cause/cure / residual:** Before real release, an enrollment phase must pin broker identity out-of-band in the same daemon process that later arms the kernel LSM, and encrypted authenticated GET/PUT/UNLOCK must use protected buffers after seal. A pin copied from the test runtime directory under hostile root is trivially substitutable. Lab plaintext legacy RPC remains enabled only for backwards-compatibility tests.
- **Evidence:** `src/broker.c`, `src/owner.c`, `src/owner_auth_client.c`, `tests/run-tests.sh`, `docs/ARMING.md`.

### T-051 — Standalone real-socket owner auth-status routine (2026-11-17)

- **Target:** ChatGPT Linux container, kernel 6.18.57 x86_64, UID 0, GCC 14.2.0, OpenSSL 3.5.5, AF_UNIX pathname socket and forked test server.
- **Threat/action tested:** Correct pinned broker identity must lead to authenticated encrypted STATUS, but substituted broker identity and altered measurement must not authenticate.
- **Method:** Compile a source-equivalent standalone owner client and helper functions against OpenSSL EVP shims under GCC UBSan, write disposable Ed25519 owner credentials in a temporary directory, launch an AF_UNIX listener, and attempt positive and substituted-pin handshakes. Add `tests/owner-auth-cli-test.c` in repo for reproducible positive, fake-pin and wrong-measurement tests with the actual linked libraries.
- **Expected:** Legitimate pinned handshake accepts encrypted STATUS reply; fake pin and mismatched measurement are rejected.
- **Observed:** Local harness output `OK profile=lab authenticated=test-only measurement=aaaa...`, then `PASS owner CLI auth-status with genuine and substituted broker pin`, exit 0, no UBSan diagnostics. Initial local shim failed a `-Werror=misleading-indentation` check; formatting corrected before successful compilation. The repo test's additional wrong-measurement variant and actual broker-test daemon remain NOT RUN.
- **Verdict:** PASS for the isolated owner-client + fake broker socket test of correct/fake pin. NOT RUN for full project integration, extra repository test case, production seal or post-arm root.
- **Interpretation:** The owner-side handshake code can operate on a real Unix-domain socket without trusting a key received from that socket. No production key release is enabled, and the remote operator's trusted pin-provisioning workflow remains unfinished.
- **Evidence:** `src/owner_auth_client.c`, `tests/owner-auth-cli-test.c`, `tryouts/2026-11-17/lab-broker-owner-auth-integration.log`.

### T-052 — Authenticated lab fixture rejects plaintext downgrade (2026-11-17)

- **Target:** Engineering-branch `src/broker.c` compiled with `ARCUM_TEST_HOOKS`; no real production broker or stock supported host executed.
- **Threat/action tested:** Can an attacker connect to `--auth-test` and bypass Ed25519/X25519 authentication by sending plaintext `STATUS`, `SESSION` or another legacy lab RPC verb?
- **Method:** Inspect the daemon accept dispatch; replace fallback for nonbinary input with an unconditional close. Set three-second send/receive timeouts and treat failed `setsockopt` as a closed connection. The first byte is only a dispatch prefilter; `arcum_handshake_broker` still checks exact magic, signed proof and measurement. Move test enrollment measurement to a file written during trusted initialization so the auth-only socket need not expose plaintext `MEASURE`. Extend `tests/run-tests.sh` with negative plaintext STATUS/SESSION tests and positive encrypted STATUS retry.
- **Expected:** The `--auth-test` socket never invokes legacy text handlers, even for malformed or stalled clients. Ordinary `--profile lab` without `--auth-test` remains backward compatible.
- **Observed:** Source and integration test changes committed. No complete `arcum-broker-test` executable or full `tests/run-tests.sh` was executed in this sandbox; the GitHub Ubuntu CI runner is still unavailable. Timeout, dispatch and negative-path behavior are therefore **NOT RUN** against the actual broker.
- **Verdict:** IMPLEMENTED; NOT RUN for actual broker and adversarial downgrade execution.
- **Cause and cure:** Previous test-only dispatcher forwarded input beginning with anything except `A` to the plaintext lab handler. Strict authenticated-mode dispatch eliminates that fallback instead of relying on a command blacklist. Explicit timeout bounds incomplete handshakes; it is not a general host-root denial-of-service solution.
- **Residual risk / follow-up:** Validate with the full repo on an Ubuntu/Debian kernel. Runtime public pin and measurement files are untrusted after hostile root and cannot provide production attestation; production remains disabled.
- **Evidence:** `src/broker.c`, `tests/run-tests.sh`, `docs/ARMING.md`, `tryouts/2026-11-17/downgrade-and-owner-exact-source.log`.

### T-053 — Exact-source owner STATUS semantics and five-case socket regression (2026-11-17)

- **Target:** ChatGPT Linux 6.18.57 x86_64 container, GCC 14.2.0, OpenSSL 3.5.5, real AF_UNIX socket listener; no /dev/kvm or live BPF LSM seal.
- **Threat/action tested:** Can a correctly encrypted and authenticated reply with an unexpected `OK` shape or wrong measurement be mistaken for a successful STATUS result? Can an incomplete socket handshake stall the owner indefinitely?
- **Method:** In `src/owner_auth_client.c`, bound both send/receive with five-second socket timeouts and compare the entire decrypted reply to the exact STATUS schema and expected signed measurement. Update `tests/owner-auth-cli-test.c` with malicious but GCM-authenticated replies. Fetch both EXACT committed source files into the local container, verify their Git blob SHAs and compile with OpenSSL EVP/IO shim support under `gcc -Wall -Wextra -Werror -O1 -g -fsanitize=undefined -fno-omit-frame-pointer -std=c11`. Run actual AF_UNIX listener and client tests.
- **Expected:** Correct pinned owner/broker exchange and STATUS result succeeds; wrong broker pin, changed expected measurement, malformed authenticated response and wrong response measurement all fail.
- **Observed:** `git hash-object owner_auth_client_from_repo.c` = `7bc6a5baa225ad2f1a06db29b49df030987769d8`; `git hash-object owner_auth_cli_test_from_repo.c` = `13f52aa5d3e47b84e29929f057c22cce30a446d4`, matching the connector-fetched GitHub blob SHA for each. Test output `PASS owner CLI auth-status correct pin, fake pin, measurement, malformed signed reply and wrong signed reply measurement`; exit 0; no UBSan diagnostics.
- **Verdict:** PASS for exact owner client and exact test source compiled against test support modules on the sandbox and the listed five real AF_UNIX cases. NOT RUN for the full repository Makefile linking, real broker-test server, host root, or stock Ubuntu/Debian VPS.
- **Interpretation:** AEAD authenticity does not alone authenticate command meaning; explicit application response validation adds protection. Five-second socket timeouts bound incomplete reads/writes, but a distributed denial-of-service or privileged root kernel attack remains outside this isolated test.
- **Residual risk / follow-up:** Run full owner and broker binaries from a complete checkout, audit memory/identity lifecycle and BPF LSM link self-protection, then consider authenticated object operations. Production readiness must stay false.
- **Evidence:** `src/owner_auth_client.c`, `tests/owner-auth-cli-test.c`, `tryouts/2026-11-17/downgrade-and-owner-exact-source.log`.

### T-054 — Independent full-executable authenticated lab regression runner (2026-11-17)

- **Target:** Private GitHub engineering branch, `Makefile`, `tests/run-auth-lab.sh`, Ubuntu 22.04 and 24.04 workflow. Current Linux 6.18.57 sandbox has no complete repository checkout or production KVM/BPF LSM access.
- **Threat/action tested:** Is the signed owner–broker lab interface reproducibly testable with actual executables without privileged `make test`, including downgrade, identity substitution and measurement substitution?
- **Method:** Implement `make test-auth-lab` that compiles the real owner and broker binaries then runs a disposable keygen/volume/init/daemon test. Test plaintext STATUS and SESSION refusal on `--auth-test`, encrypted genuine STATUS reply, fake broker identity pin refusal, wrong signed expected measurement refusal and legitimate retry. Add bounded `timeout`, output capture and robust cleanup. Return exit 77 only on recognized unsupported/permission-denied secretmem failures, otherwise distinguish failures. Add Ubuntu CI matrix step with evidence artifact `auth-lab.log`.
- **Expected:** Full-binary PASS on a capable kernel, BLOCKED only when required secretmem is unavailable, FAIL for any protocol or build defect.
- **Observed:** Exact `tests/run-auth-lab.sh` source fetched from GitHub into sandbox; `git hash-object` = `a4c658b0864adfcda31c6dfc542198eb0bbaed49`, equal to GitHub's content SHA; `bash -n` exited 0 without diagnostics. Complete `make test-auth-lab` NOT RUN: the private repository checkout is unavailable in the sandbox and prior GitHub Ubuntu Actions jobs did not allocate runners.
- **Verdict:** PASS for exact-source Bash syntax only; IMPLEMENTED build/test/CI integration; NOT RUN for actual owner/broker executable integration and stock supported kernels.
- **Interpretation:** A test harness and compiler target are not evidence the underlying binary has passed. Production still refuses arming with `owner-channel-required`; this lab-only test cannot establish post-arm root confidentiality.
- **Residual risk / follow-up:** Run `make test-auth-lab` on Ubuntu 22.04/24.04 and Debian 12 with secretmem; inspect any compiler/runtime failures, then run kernel and LSM adversarial regressions on actual KVM VPS. Address GitHub Actions runner allocation separately.
- **Evidence:** `tests/run-auth-lab.sh`, `Makefile`, `.github/workflows/bpf-regression.yml`, `docs/ARMING.md`, `tryouts/2026-11-17/real-binary-auth-lab-runner.log`.

### T-055 — Object-granular Landlock policy read and encrypted volume write (2026-11-17)

- **Target:** Actual `src/landlock.c`, `src/broker.c`, `src/arcum.h`, `tests/landlock-path-test.c` source on engineering branch. Local Linux 6.18.57 container, GCC; no KVM/BPF LSM and kernel Landlock syscall unavailable.
- **Threat/action:** Policy manifest outside the old allowlist becomes unreadable after sandbox arm, causing `guard_inputs()` to terminate an otherwise healthy broker. Volume-parent rule gives broker access to unrelated sibling files.
- **Method:** Add policy argument to broker Landlock API; require existing regular, nonsymlink policy with exact `READ_FILE` rule, and existing regular, nonsymlink encrypted volume with exact `READ_FILE/WRITE_FILE` plus ABI-supported `TRUNCATE`. Keep the original runtime metadata allowance; fail on missing policy/volume. New child-process kernel regression verifies policy read and denial of write/sibling access, volume read/write and denial of sibling access. Compile a standalone kernel Landlock primitive probe on the available container.
- **Expected:** Integrity rehash works without broad manifest-directory access; sibling volume/policy files denied by real kernel. Unsupported kernels explicitly BLOCKED.
- **Observed:** New source and full-suite test target committed. The standalone kernel probe compiled successfully, but its Landlock ABI query returned `-1/ENOSYS` (errno 38) and exited `77 BLOCKED`. No Landlock rule installed; no actual confinement/deny test executed. The full repository-linked broker and test executable remain NOT RUN.
- **Verdict:** IMPLEMENTED source; standalone kernel-probe compilation PASS; **BLOCKED** for actual Landlock enforcement and **NOT RUN** for broker integration. No confidentiality PASS.
- **Cause/cure:** Missing read allowance for the policy causes false halt under active sandbox. Unnecessary directory-wide volume authority violates least privilege. Exact-file rules and dedicated regression were implemented; run on a supported Landlock-enabled stock host.
- **Risks/follow-up:** Runtime grants remain broad for metadata and can override exact-file rights if paths overlap; T-056 addresses this by rejecting overlap. External host root and BPF link detachment remain unresolved.
- **Evidence:** `src/landlock.c`, `tests/landlock-path-test.c`, `tryouts/2026-11-17/landlock-exact-inode-policy-test.log`.

### T-056 — Fail-closed additive-rule path layout safety (2026-11-17)

- **Target:** Pure `arcum_landlock_layout_safe()` helper and portable `tests/landlock-layout-test.c`, kernel-independent; local Linux 6.18.57 GCC with UBSan.
- **Threat/action:** Writable runtime Landlock grant silently overrides the apparently exact volume or policy file rules when either protected file is nested in runtime. Hardlinks and symlinks may cause unexpected shared inode permissions.
- **Method:** Canonicalize paths, require actual regular policy and volume, distinct inode and genuine directory runtime. Reject overlapping writable runtime, root `/` runtime, final-component symlinks, hardlink aliases, nonexisting files and null path before any Landlock syscall. Add portable test target to `make test-portable`, leaving the actual kernel child probe separate.
- **Expected:** Safe nonoverlapping layout accepted; unsafe aliases, writable-overlap and missing paths refused without kernel support.
- **Observed:** A source-equivalent C implementation of the same layout helper and ten cases compiled with `gcc -Wall -Wextra -Werror -O2 -std=c11 -fsanitize=undefined -fno-omit-frame-pointer`; output `PASS Landlock path layout 10 standalone cases, no kernel dependency`, exit 0 with no UBSan diagnostics. The actual complete repo-linked portable test was not run.
- **Verdict:** PASS for **source-equivalent pure helper** and ten local cases; IMPLEMENTED repository code and tests; NOT RUN for whole-repo build, kernel-Landlock file enforcement (ENOSYS BLOCKED).
- **Cause/cure:** Landlock path allows are additive, not overriding deny rules. Reject bad installation layouts at startup rather than promise object-granular rights while runtime broad rights apply.
- **Risks/follow-up:** Full repo compiler/linker results, kernel enforcement on Ubuntu 22.04/24.04/Debian 12, BPF LSM link-detach and host-root tests are outstanding. Volume and policy now must live outside writable runtime.
- **Evidence:** `src/landlock.c`, `tests/landlock-layout-test.c`, `tryouts/2026-11-17/landlock-layout-sandbox.log`.

### T-057 — AES-GCM index length zero bypass and authenticated index parser hardening (2026-11-17)

- **Target:** Actual GitHub `src/volume.c` on the engineering branch; a local Linux 6.18.57 x86_64 sandbox with GCC 14.2.0 and OpenSSL 3.5.5 for source-equivalent crypto-index tests. Supported Ubuntu 22.04/24.04, Debian 12 and live KVM broker not available here.
- **Threat/action:** Post-arming host file writer changes the *mutable* 32-bit index length at offset `ARCUM_OFF_INDEX_CT_LEN=192` to zero. Earlier parser treated zero as a valid empty index and returned success without GCM verification, although `volume_create` always encrypts the 8-byte count/reserved empty index. Existing object GET could yield false `AR_NOTFOUND`, and a PUT could operate on an unauthenticated empty index.
- **Method:** Remove special `ct_len==0` success branch, reject all lengths below eight or above index capacity with `AR_INTEGRITY`, require authenticated exact record-count length after GCM success. Add `tests/volume-index-integrity-test.c` linked against real Arcum volume/crypto modules to exercise valid empty/populated indexes, direct zero/short/oversize length writes, tag and ciphertext flips, GET/PUT integrity errors and restoration of original encrypted header. Add `make test-volume-integrity`, full test runner and Ubuntu CI artifact step; distinguish exit 77 BLOCKED when `memfd_secret` unavailable.
- **Expected:** No unauthenticated index can be treated as empty. Clean volume GET/PUT succeeds; tampered lengths, GCM tags and encrypted metadata cause `AR_INTEGRITY`; restoring original valid bytes recovers normal GET.
- **Observed:** Source fix/test target/CI changes committed. In local sandbox, a source-equivalent copy of the `decrypt_index` guard/parser and OpenSSL EVP AES-GCM shim passed an authentic empty index and denied length 0, 7 and 3073 and a modified tag: `PASS source-equivalent AES-GCM index: authentic empty allowed, length 0/7/3073 and bad tag rejected`; exit 0 with no UBSan diagnostics. Source-equivalent local test SHA256 `746356e11942af277cef4ddb3a08bbb1568514bc0c8617fdda64e0e03f75d2ea`. The full repository-linked `make test-volume-integrity` including actual GET/PUT and ciphertext bit flips has **NOT RUN**; CI runners remain unavailable.
- **Verdict:** IMPLEMENTED source-level bug fix; PASS for source-equivalent AES-GCM index parsing unit; NOT RUN for whole-repository disk/GET/PUT integration or host-root adversary.
- **Cause/cure:** Nonauthenticated length zero was incorrectly used as a sentinel for an empty index. Empty indexes in this volume format are always valid encrypted ciphertext; change zero to fail-closed integrity failure and enforce canonical authenticated count/length.
- **Residual limitations:** Authenticated encryption does not stop restoring a prior entirely valid volume snapshot. No trusted off-host monotonic checkpoint exists. Privileged root BPF LSM link detach, AppArmor and actual Firecracker jailing remain unverified.
- **Evidence:** `src/volume.c`, `tests/volume-index-integrity-test.c`, `Makefile`, `.github/workflows/bpf-regression.yml`, `tryouts/2026-11-17/index-length-authentication-bypass.log`.

### T-058 — Object-read least privilege: encrypted volume GET uses O_RDONLY (2026-11-17)

- **Target:** GitHub engineering branch `src/volume.c` and `tests/volume-index-integrity-test.c`; local Linux 6.18.57 x86_64, GCC 14.2.0, effective UID 0 preparation and child UID/GID 65534.
- **Threat/action:** Every GET previously used an O_RDWR file descriptor via `load_for_update()`, requiring write capability even when reading and unnecessarily expanding object authority. Read-only volumes or DAC-restricted files would fail despite no update.
- **Method:** Introduce a checked shared header loader accepting exactly O_RDONLY or O_RDWR with O_NOFOLLOW/O_CLOEXEC; use O_RDONLY for `volume_get` and O_RDWR for `volume_put`. Extend disposable full-repo storage regression to check GET success under mode 0400 and PUT refusal, but skip DAC check under UID 0. Build a standalone source-equivalent C file-access smoke test, fork and drop UID/GID to 65534, attempt read-only, read/write and symlink open.
- **Expected:** Read-only GET succeeds with read permission alone; updating still requires write permission; no symlink-following regression.
- **Observed:** Source changes and full storage test addition committed. The local source-equivalent access test compiled with `gcc -Wall -Wextra -Werror -O2 -std=c11 -fsanitize=undefined -fno-omit-frame-pointer`. Initial local test-only compile had a misleading-indentation warning under `-Werror`; corrected before execution. Final output `PASS source-equivalent encrypted volume IO: unprivileged read-only allowed, write denied, symlink denied`, exit 0 with no UBSan diagnostics. The actual linked Arcum `volume_get` and `volume_put` DAC test remains NOT RUN.
- **Verdict:** IMPLEMENTED GET loader access-mode correction; PASS for source-equivalent unprivileged DAC/symlink test; NOT RUN for whole repository/Ubuntu/Debian build and production broker.
- **Cause/cure:** Reuse of an update-only loader by GET conferred unnecessary write privileges. Separate readable and writable open modes without changing the authenticated encrypted volume format.
- **Limitations/follow-up:** This protects an inward file handle; hostile root retains access to host disk, can replay older authenticated ciphertext, and can attack unresolved kernel BPF/AppArmor/Firecracker controls. Run `make test-volume-integrity` as non-root on supported kernel before claiming full integration.
- **Evidence:** `src/volume.c`, `tests/volume-index-integrity-test.c`, `tryouts/2026-11-17/volume-read-only-least-privilege.log`.

## Engineering Rules (software-only)

1. Object-centric enforcement: deny anything touching Arcum objects unless the caller is Arcum. Map every protected asset to its access paths and controls.
2. Valuable host-visible persistent data only as ciphertext. Explicitly account for any plaintext that must exist during execution.
3. Seal security policy after arming and test the sealing boundary from a live root shell. Any success is a hard failure.
4. Bind owner key release to an authenticated, pinned-key channel terminating inside the protected broker. Prefer a signed measurement of the sealed state before releasing the key.
5. Fail closed: any self-check failure zeroes keys and halts the guest. Separate integrity failures from availability failures.
6. Firecracker must be started via jailer (or equivalent) as an unprivileged process with private namespaces, seccomp, and Landlock. These remain inward controls only.
7. Maintain reproducible builds, signed artifacts, and an auditable decision/evidence history.
8. Never claim invisibility to a compromised kernel or provider, resistance to stop/freeze/starvation, that namespaces/hidepid/keyctl/memfd_secret alone stop root, or that attestation proves the host is honest.

## Red-team baseline (must stay green after every kernel/package update)

From a live root shell after arming, the following must be denied or produce only ciphertext / residual metadata:

- ptrace / gdb / strace / /proc/PID/{mem,maps,environ,stack,ns}
- process_vm_readv / pidfd_getfd
- kill / cgroup.kill / cgroup.freeze (or heartbeat + key wipe if externally starved)
- module load / kexec / lockdown downgrade
- /dev/mem / kcore / kprobes / bpftrace
- bpftool detach / pin removal / mount over bpffs
- AppArmor teardown / policy replacement
- Reading VM image, config, or /dev/mapper plaintext
- Core dumps
- systemd-run / cron / docker-libvirt-snapd re-escalation
- Reading secrets from journald / dmesg / audit
- Binary swap on disk (detected by self-check)

Any pass-through by root is recorded as residual, not hidden.

Current baseline on this kernel is not green. T-009 records ptrace attach and signalling as failures. T-020 records a DEK half in XMM during `GET`. T-021 records that a redirected `write` copies the 32-byte DEK out of `secretmem`. T-018 records that stopping the watcher restores ptrace. T-022 records that the LSM program still does not load here. T-023 and T-024 record the seal and secretmem on a Debian 6.1 cloud guest, not on this host. T-025 records that same guest running `arcum-broker` in production: `arm` exited 0, unlock reached `KEY_HELD`, and root `PTRACE_ATTACH`, `process_vm_readv`, and `SIGKILL` returned `EPERM`. The host gate after the probe fix is still `production_capable=false` (`bpf-lsm,apparmor,landlock,firecracker,jailer,btf`). Binary swap, volume ciphertext, secret-page bulk reads, and the closed secret fd held on this host in earlier tryouts. The rest of the list is BLOCKED or NOT RUN on this kernel.
