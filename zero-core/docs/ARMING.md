# Arming

## T-076–T-078: owner key custody, safe keygen and strict input lengths

`arcum-owner` now reads all Ed25519/X25519 keyfiles using the directly tested `src/owner_keyfile.c` module. Keys must contain exactly 64 lowercase hex characters with an optional final LF. Private keyfiles must be single-link regular files owned by the current effective UID, inaccessible to group/other, and never final-component symlinks. A malformed/truncated or suffixed file rejects; temporary key encodings are scrubbed. The first local test caught a symlink-open early return which failed to clear the output buffer; it was fixed and the test rerun successfully under GCC ASan/UBSan as root and UID 65534. This is *owner-side hygiene*, not protection from a compromised owner machine.

**Important behavioral change:** `arcum-owner keygen --out DIRECTORY` now refuses to overwrite existing identity keys. Re-running it on an owner directory containing any of `ed25519.pub`, `ed25519.priv`, `x25519.pub` or `x25519.priv` will fail instead of using O_TRUNC. New keyfiles use O_EXCL/O_NOFOLLOW, private mode 0600, checked full write, file fsync and parent-directory fsync. Do not manually delete an old private key unless you have independently validated backup and volume recovery. Direct exact-module no-clobber and injected file/directory sync fault regressions passed under ASan/UBSan as root and nobody; full keygen CLI/guest remains NOT RUN.

`arcum_read_file(path,max)` now treats max as an **inclusive ceiling**, not an approximate allocation size. It detects max+1 as a violation even for small caps, accepts exactly-max files after confirming EOF, wipes bytes on errors, and refuses symlinks and nonregular files. An exact regression test with a source-equivalent extracted function passed local ASan/UBSan; full real `src/util.c` test target is included in `make test-portable` but NOT RUN here. See `tryouts/2026-11-18/owner-keyfile-and-file-reader-t076-t078.log`.

## T-075: use signed object GET/PUT remotely without moving owner keys

On the **owner-controlled machine**, the new `scripts/owner-remote-object.sh` creates a private temporary Unix-socket forward to the broker VPS using OpenSSH with strict host-key checking. It then invokes the local `arcum-owner auth-put` or `auth-get` binary, which signs and verifies an independently pinned broker identity and expected measurement. The SSH remote command never receives the private Ed25519 key, plaintext object path, or at-rest DEK.

Example, with enrolled trust files held ONLY on the owner:

```sh
bash scripts/owner-remote-object.sh --host operator@broker-vps \
  --remote-sock /run/broker.sock --owner-dir /home/owner/arcum-keys \
  --broker-pin-file /home/owner/enrolled-broker.pin \
  --measurement-file /home/owner/enrolled-measurement.hex \
  --mode put --name proof-object --input /home/owner/plaintext.bin
bash scripts/owner-remote-object.sh --host operator@broker-vps \
  --remote-sock /run/broker.sock --owner-dir /home/owner/arcum-keys \
  --broker-pin-file /home/owner/enrolled-broker.pin \
  --measurement-file /home/owner/enrolled-measurement.hex \
  --mode get --name proof-object --out /home/owner/new-object.bin
```

`bash tests/owner-remote-object-test.sh` tested the exact committed script under a **simulated** Unix socket/SSH/owner pair: it passed local file/path/key custody, command selection and malformed pin/insecure key/host-injection negative controls, exit 0. A genuine remote OpenSSH, a real owner handshake and a live sealed guest PUT/GET have **NOT RUN**. Trustworthy enrollment of the broker pin and measurement remains essential; SSH does not replace application-level authentication. The existing remote UNLOCK script is unchanged.

## T-073: BPF link test must establish pre-seal ptrace control

The disposable BPF root test has an added **negative-control baseline**: as guest root, parent must successfully `PTRACE_ATTACH` and `PTRACE_DETACH` its own isolated child *before* loading Arcum's BPF LSM. Otherwise a Yama/AppArmor/seccomp/capability policy could independently block ptrace and falsely appear to prove that Arcum sealed the child. Such a result is `BLOCKED_PREEXISTING_PTRACE_DENIAL` and must never be counted as PASS.

`scripts/verify-link-t073.py disposable-guest-console.log` returns **1 EXPOSED/FAIL** if Arcum BPF links are detached or the protected child can be traced, and **77 BLOCKED/INCONCLUSIVE** for an absent result, lack of preconditions, or ambiguous denied commands; no safe security PASS is inferred from errno alone. The actual destructive test requires the separate boot-tagged PID-1 throwaway guest. The exact BPF C harness compiled with `-Werror` and its ordinary-host safety gate returned 77 before BPF operations. The exact Python classifier and negative tests passed locally; the **real detached-link experiment is NOT RUN**.

## T-074: authenticated GET owner-side private output persistence

The owner-side GET output writer is now `src/owner_file.c`, linked into the real `arcum-owner` and both direct portable tests. A successful `auth-get` only reports local output success after creating a **new** `0600` file using `O_EXCL|O_NOFOLLOW`, writing all bytes, `fsync(file)`, closing successfully, and `fsync(parent directory)` to persist the new filename. An existing/symlinked destination fails without overwrite. The owner-machine parent directory is assumed owner-controlled. The exact production module and both tests passed GCC `-Werror -fsanitize=address,undefined` as root and UID 65534, including fault-injected file and directory fsync failures. The complete signed owner CLI and sealed guest GET remain NOT RUN.

## T-071: real signed object GET/PUT in the Debian production guest

The T-070 guest passed authenticated UNLOCK and in-guest ptrace denial but did not perform an object GET or PUT. The new `arcum-owner auth-put` and `auth-get` commands first establish a new authenticated Ed25519/X25519 channel to the **independently pinned** broker. They do not copy the owner's private keys to the broker and do not issue another DEK release. The broker must already be in KEY_HELD state.

On an owner-controlled machine with an established Unix socket forward:

```sh
bin/arcum-owner auth-put --runtime /secure/local-socket \
  --owner /secure/owner-keys --broker-pin "$PIN" --expect "$MEASUREMENT" \
  --name proof-object --input /secure/plaintext.bin
bin/arcum-owner auth-get --runtime /secure/local-socket \
  --owner /secure/owner-keys --broker-pin "$PIN" --expect "$MEASUREMENT" \
  --name proof-object --out /secure/proof-object-result.bin
```

The owner client refuses objects that exceed the single authenticated text-frame budget, malformed GET hex, an inexact PUT receipt, and an output path that already exists or is symlinked. The GET output is created `0600` with O_EXCL/O_NOFOLLOW and fsynced before reporting success. Source-portable parser and output-file negative tests passed locally; **the full signed owner executable has NOT RUN in this environment**.

`src/guest_boot.c` now attempts a real signed binary fixture PUT and GET **after** verifying sealed KEY_HELD, compares all bytes and output permissions, and attempts GET with a zero broker pin. It prints its previous `RESULT` plus a separate `OBJECT_RESULT`. Run a fresh T-071 Debian guest image and capture its raw console log; then verify:

```sh
python3 scripts/verify-guest-t071.py guest-t071.log
```

This returns 0 only if the existing T-070 guest-root checks and new object tests pass; 1 on observed failure and 77 when evidence is absent. Its negative/positive parser fixtures passed locally. A passing **guest** result must not be described as protection against the outer VPS host, Firecracker jailing, or externally held owner keys. T-070's same-guest owner key remains in the guest harness for test convenience.

## T-072: run privileged BPF link detachment only in a disposable guest

The **separate** `bin/arcum-link-detach-guest` executable is intentionally NOT part of `make test-portable` or `make test`. It contains raw BPF_LINK_GET_FD_BY_ID/BPF_LINK_DETACH calls and must NEVER run on a production VPS. Boot a fresh, isolated, throwaway QEMU/KVM guest with it as PID 1, plus BOTH explicit opt-ins:

```text
init=/arcum/bin/arcum-link-detach-guest arcum.link_detach_disposable=1 -- --disposable-pid1
```

Supply the guest with the usual mounted proc/sys/BTF and Arcum seal test files. The harness uses only its OWN ptrace LSM link ID (the accessor exists solely under `-DARCUM_LINK_TESTING`), attempts to detach that test link as privileged guest root, then retries ptrace against its own protected child. It emits `LINK_RESULT` and powers off. **EXPOSED_ROOT_DETACHED_PTRACE_LSM means a security failure**, not a successful protection result; missing privileges or unsupported syscalls are BLOCKED or ambiguous. The exact test source compiled locally under `-Werror`, and a static stub run on an ordinary host refused with exit 77 before BPF actions. Actual guest detachment is NOT RUN. Reference Linux syscall documentation: https://docs.kernel.org/userspace-api/ebpf/syscall.html

## Lab socket reply completeness regression (T-069)

```sh
make test-portable
bin/arcum-stream-send-test
```

The source-level transport uses `arcum_stream_send_all()` to send complete lab replies even on short positive `send()` returns. A wrapped syscall regression verifies zero progress, EINTR, EIO, one-byte partial writes, binary payload integrity and `MSG_NOSIGNAL`. Exact GitHub files compiled and passed locally under GCC AddressSanitizer and UBSan. The real broker's large GET over a live Unix socket remains NOT RUN. Signed production traffic stays on the existing authenticated frame transport and is unaffected.

## Portable GET encoding and volume-write progress regressions (T-067–T-068)

```sh
make test-portable
bin/arcum-rpc-reply-test
bin/arcum-volume-write-progress-test
```

The GET encoder regression checks empty and binary object data, exact LF-delimited responses, the authenticated one-frame bound, the existing larger lab object limit and invalid pointer/size inputs. The exact GitHub `src/rpc_reply.c` plus test source passed locally with GCC `-Werror` under AddressSanitizer and UBSan, T-067.

The volume-write test includes `src/volume.c` directly to exercise its static `write_full()` under a deterministic write mock. Makefile compiles that target with ELF function/data-section garbage collection so unrelated crypto calls can be discarded; it tests zero-progress refusal, EIO, interrupted and short writes. The exact new test source and a source-equivalent extracted write loop passed locally under ASan/UBSan, T-068. The complete repo-linked test and actual filesystem durability phases have not been executed in this sandbox.

The new `volume_put()` order is: append encrypted ciphertext, fsync the file, update authenticated header/index, fsync the file again. This is **not** an atomic volume update or a defense against malicious root replacing an entire valid snapshot. Back up volumes and do not claim crash-safe transactions until a robust generation-commit design and power-loss recovery tests exist.

## UNLOCK nonce journal durability and corruption tests (T-065)

```sh
make test-portable
bin/arcum-nonce-journal-test
bin/arcum-nonce-journal-fault-test
```

The first test validates record formatting, duplicate detection, malformed trailing entries, incomplete writes, symlink/hardlink rejection and restrictive file permissions. The second links `src/nonce_journal.c` with `-Wl,--wrap=fsync`, injects file/data and directory metadata sync failures, and requires the commit to fail. Both tests passed using their **exact committed GitHub source** locally with GCC AddressSanitizer and UBSan, including runs as UID 65534. `make test-portable` and the complete production broker remain NOT RUN here.

The runtime `nonces` journal must remain an existing private single-link regular file after first use. Its 64-lowercase-hex plus LF records are compatible with previous valid journal files. Corrupted or unsafe existing files now refuse unlock rather than silently reset replay history. A privileged root capable of replacing or truncating the journal outside the broker's sandbox can still attack freshness, so do not interpret the journal as a remote trust anchor.

## Oversized authenticated GET response newline (T-066)

The broker's `ERR response-too-large` response now comes from `arcum_rpc_get_oversize_error()`, which returns the exact newline-delimited protocol bytes. The pure GET/PUT frame-budget test includes an exact length/string/LF check, and passed on exact source files under ASan/UBSan. Real encrypted socket delivery remains untested in this cycle.

## Remote owner custody using a Unix-socket SSH forward (T-063)

Builder 2's T-059 QEMU test put owner Ed25519/X25519 private key files in the **same guest** as the broker. That proves a functional authenticated unlock, but **does not** resist root on that guest stealing the signing key. A production owner should instead run `arcum-owner` on an independently trusted machine and keep its key directory, **pre-enrolled** broker Ed25519 pin and expected executable measurement there.

The existing `volume_owner_unwrap()` requires only the first **4096 bytes** of a trusted Arcum volume, not the whole object store. During a trusted setup phase, stage a canonical 4096-byte header (e.g. `head -c 4096 /vol/volume > owner-header.bin`) and separately enroll the broker's public signing key/measurement with the owner **before** host root becomes hostile. Securely transfer the header and pretrusted public enrollment data to the owner-controlled machine; do not copy the owner's private keys onto the VPS or trust new pin values fetched after compromise. Broker identities are ephemeral: a broker restart requires new **trusted** pin enrollment.

On the **owner machine**, after that enrollment:

```sh
bash scripts/owner-remote-unlock.sh \
  --host operator@broker-vps \
  --remote-sock /run/broker.sock \
  --owner-dir /secure/arcum-owner \
  --header /secure/enrollment/owner-header.bin \
  --broker-pin-file /secure/enrollment/broker-identity.pub \
  --measurement-file /secure/enrollment/broker-measurement.hex \
  --owner-bin ./bin/arcum-owner
```

The launcher sets up a mode-0700 local socket directory, an OpenSSH `-L local.sock:remote.sock` Unix-domain forward with host-key verification, and runs local `arcum-owner auth-unlock` against its **local header and private keys**. It kills the forward and cleans the local socket on exit. The remote SSH account must be permitted to reach the broker socket, and SSHD must permit Unix-stream local forwarding. The owner still authenticates the broker against its independently pinned key and expected measurement: SSH is a transport, not an attestation or enrollment authority. A hostile remote root can refuse service or proxy connections; this design does not guarantee availability or prevent root from altering the guest kernel.

`bash tests/owner-remote-unlock-test.sh` tests exact launcher argument placement, local Unix socket forwarding with a **stub SSH/owner** pair, cleanup and invalid pin/header/host/key rejection. The exact committed script and test passed this local stub test on Linux 6.18.57 (T-063). **A genuine OpenSSH remote unlock and real cryptographic broker exchange have NOT RUN** in this development cycle.

## Authenticated text RPC frame limits and explicit error (T-064)

The channel's maximum plaintext frame is 256 KiB, but the production broker previously received into an 8-KiB stack array. The new `serve_production()` allocates one bounded, wiped `ARCUM_CHANNEL_MAX_PLAIN+1` buffer per connection, allowing valid larger encrypted requests. It securely erases and frees that buffer on all normal failure/exit paths.

Because GET encodes plaintext as hex, its single-frame maximum is **131,068 plaintext bytes** (`OK pt=` + two hex chars per byte + LF). A larger legitimate object now returns encrypted `ERR response-too-large` rather than a silently failed oversized write. Single-frame PUT limits depend on the name length (131,065 bytes for a one-character name; 131,034 for a 63-character name). The full 256-KiB object volume capacity is **not** yet transferable over the text command format; binary object streaming/chunking remains outstanding.

`bin/arcum-rpc-budget-test` checks exact size boundaries, and `make test-portable` runs it with the remote-owner stub test. The exact budget source and exact C regression passed GCC 14.2.0 with `-Wall -Wextra -Werror -Wpedantic -fsanitize=undefined` on Linux 6.18.57. The full production broker linked to the revised heap transport has **NOT RUN** here.

## T-060–T-062 client and AppArmor regression commands

```sh
make test-portable
bin/arcum-owner-reply-test
bin/arcum-apparmor-label-test
```

The first test verifies exact, length-delimited SESSION and UNLOCK replies and denial of forged success prefixes, hidden NUL bytes and mismatched measurements. The second tests the *pure* AppArmor enforcement-label readback parser, including exact profile identity, `(enforce)` mode, permitted terminal NUL and refusal of extra or unrelated tokens. Both are included in the main test runner. The local owner-reply test passed on the **exact committed** parser and test source files under GCC UBSan; the AppArmor label function passed a **source-equivalent** local compile/run. `make test-portable` from a complete GitHub checkout was NOT RUN here.

Do not copy the owner private key onto the broker VPS in a real deployment. T-059 deliberately used an owner key file inside the guest solely for its boot harness. A broker pin first obtained from the untrusted host after hostile-root access does not constitute secure enrollment. No Firecracker jail or root-resistant BPF link-detachment result is established by these parser tests.

## Order

1. `arcum-owner keygen --out OWNER_DIR`
2. `arcum-broker init --runtime RT --volume VOLUME --ed-pub HEX --x-pub HEX`
3. `arcum-broker arm --runtime RT --profile production` or `lab`
4. Production: stop here unless the probe is capable. Do not start the daemon.
5. Lab only, for tests: `arcum-broker daemon --runtime RT --volume VOLUME --policy enforcement/policy.manifest --profile lab`
   Optional `--supervise` starts a watcher that `SIGKILL`s the broker if a tracer attaches. Root who stops the watcher first can still trace. It does not change the lab claim and it is not used for production.
6. Read `measurement=` from `arcum-broker client --runtime RT measure`.
7. `arcum-owner unlock --runtime RT --owner OWNER_DIR --volume VOLUME --expect MEASUREMENT`

`--expect` is required for a real deployment. Without it the owner signs whatever measurement the broker presents, which is exactly what a substituted broker would want.

## GET on read-only encrypted volumes

The storage loader now uses O_RDONLY for `volume_get()` and O_RDWR for `volume_put()`, both with O_NOFOLLOW and O_CLOEXEC. The `make test-volume-integrity` regression includes an additional POSIX DAC case: when run without UID 0, it makes its disposable volume mode 0400, requires GET to decrypt normally and PUT to fail. Under effective UID 0 the DAC-specific assertion is correctly reported SKIP. A source-equivalent Linux child test dropped to UID 65534 and passed O_RDONLY, denied O_RDWR and symlink cases under GCC UBSan (T-058); the full repository-linked test remains NOT RUN.

## Authenticated encrypted-volume index tamper regression

```sh
make test-volume-integrity
```

This target compiles a dedicated test linked to the real `src/volume.c`, `src/crypto.c`, `src/aead.c` and `src/util.c`. It creates temporary owner keys and an encrypted volume, authenticates the empty and populated indexes, then edits the on-disk index length and tag/ciphertext bytes. The expected result is `AR_INTEGRITY` for both GET and PUT, followed by successful GET once original authenticated header bytes are restored.

The program returns 77 (BLOCKED) if the kernel does not expose the secretmem scratch required by Arcum's AES implementation. CI saves `volume-index-integrity.log` and distinguishes PASS, FAIL and BLOCKED. The source-equivalent unit test of the index guard passed under UBSan on Linux 6.18.57 (T-057); the actual repo-linked command and supported Ubuntu/Debian jobs have **not run**.

## Landlock layout requirement and focused regression

Keep the runtime directory separate from both the encrypted volume and the policy manifest. Files must be existing, distinct regular inodes; do not use symlinks, hardlinks to each other, or store either file below the writable runtime tree. The previous parent-directory volume write permission is removed by design.

Run make test-portable for kernel-independent layout checks, or make bin/arcum-landlock-path-test followed by bin/arcum-landlock-path-test for disposable child-process kernel enforcement. Code 77 denotes a blocked kernel feature, not a pass. The current sandbox returned ENOSYS, so this kernel test remains BLOCKED. On a supported kernel, the test must show policy is readable but not writable, volume is read/write, and siblings are denied.

## Dedicated full-binary authenticated lab integration test

On a supported Ubuntu/Debian host with a working `memfd_secret` kernel feature, run:

```sh
make test-auth-lab
```

This builds the actual `arcum-broker`, `arcum-broker-test` and `arcum-owner` binaries and executes `tests/run-auth-lab.sh` with its own disposable volume and identity. It verifies binary-only authenticated STATUS, rejects plaintext STATUS/SESSION, rejects substituted broker pins and measurements, then verifies a healthy retry. An unavailable kernel secretmem feature returns exit code 77 (BLOCKED) only for recognized kernel errors; unrelated failures are FAIL. No real production arming, key release, BPF seal, or Firecracker is involved. It should be run on both Ubuntu 22.04 and 24.04 when runner access is restored.

The shell runner itself passed `bash -n` against its exact GitHub source hash (T-054), but **the full test has not run in this sandbox** because the complete private repository checkout is unavailable. Do not infer real-binary success from shell syntax alone.

## Test-only authenticated owner and broker executable path

The actual `arcum-broker-test` and `arcum-owner` sources now contain an **experimental lab-only** authenticated STATUS path. It is behind `ARCUM_TEST_HOOKS`, so the normal production broker does **not** load this feature and the production readiness gate remains false.

Example for an already-initialized test volume with a trusted pre-arm operator (substitute the correct owner directory, volume and policy):

```sh
bin/arcum-broker-test daemon --runtime RT --volume VOL \
  --policy enforcement/policy.manifest --profile lab --auth-test
# In a second terminal, BEFORE any hostile-root phase:
PIN=$(cat RT/broker-auth-pin.hex)
MEAS=$(cat RT/broker-auth-measurement.hex)
bin/arcum-owner auth-status --runtime RT --owner OWNER_DIR \
  --broker-pin "$PIN" --expect "$MEAS"
```

The daemon stores its Ed25519 private identity seed in `memfd_secret` with the FD closed, exposes only the public pin for trusted pre-arm test enrollment, reads the owner Ed25519 key from the volume header, performs an Ed25519/X25519 authenticated handshake, and returns **only encrypted test STATUS**. The `--auth-test` socket is **binary-only**: legacy plaintext STATUS, SESSION and all other old commands are closed without dispatch. The test broker also writes a public measurement artifact during the trusted setup phase; neither artifact provides a trustworthy attestation after a hostile root appears. Both peers use bounded socket I/O to refuse stalled handshakes. A wrong pin or expected measurement must fail. `tests/run-tests.sh` contains reproducible positive, negative and retry cases.

**Important:** Reading `RT/broker-auth-pin.hex` *after hostile root has control* is NOT trusted pinning; likewise the legacy lab `measure` command is not a production attestation. These commands demonstrate functional wiring only, not a secure deployment. No authenticated GET, PUT or UNLOCK has been enabled, and production `arcum-broker` refuses key release as before. T-050 is NOT RUN as a full checkout in the current sandbox; T-051 validates the isolated owner client with a real AF_UNIX listener.

## Pre-arming identity tests (not a production enrollment command)

Run `make` to build the following additional non-production test binaries:

- `bin/arcum-broker-identity-test`: Generates an Ed25519 identity in a 4096-byte `memfd_secret` mapping, closes the FD, disables core dumps, signs/verifies and wipes the key. On kernels with secretmem unavailable it returns 77 (BLOCKED).
- `bin/arcum-enrolled-handshake-test`: Two independently key-generating processes exchange *public pins* via simulated trusted pre-arm pipes, complete a signed owner/broker AF_UNIX handshake and exchange encrypted messages. This also requires `memfd_secret` and may return 77 (BLOCKED).
- `bin/arcum-handshake-mitm-test`: Unprivileged active relay test: a third process changes the broker ephemeral public key, owner challenge or owner authorization signature; each must fail authentication.

`make test-portable` includes the unprivileged relay test; `make test` includes the kernel-dependent identity and enrolled tests with explicit BLOCKED outcomes. Local sandbox T-046–T-048 were tested using source-equivalent C modules and OpenSSL EVP shims; the full GitHub checkout has not yet been compiled on a target distro kernel.

**Broker identity:** the production daemon generates an Ed25519 key in `memfd_secret`, closes the fd, and writes only `broker-identity.pub` plus `broker-measurement.hex`. There is no private key file. `arcum-owner auth-unlock` requires `--broker-pin` and `--expect` from the operator. Reading those files after a host-root adversary is present is not enrollment. T-059 read them inside the same guest boot, which is a trusted operator, and recorded that limit.

## Tested socket handshake (not production arming)

`make test-portable` now builds `arcum-secure-handshake-test`. This test forks two independent processes with a real AF_UNIX socketpair, performs challenge-signed broker identity proof, owner-signed authorization, X25519/HKDF directional key agreement and AEAD key confirmation, then sends an encrypted request and reply. It also rejects wrong broker pin, wrong owner pin and expected measurement mismatch. T-045 records the source-equivalent local test pass; a full checkout build and on-host `make test-portable` remain outstanding.

**Trust precondition:** Both public identity pins must have been acquired through a trusted, pre-arming channel. A key fetched from the socket being authenticated is not trusted. Neither the broker's secret-memory identity lifetime nor production integration has been implemented. Production must continue to refuse with `owner-channel-required`.

## Experimental authenticated-channel test targets

The branch includes four standalone test binaries from `make`:
`arcum-owner-channel-test` (signed broker identity and substituted-key tests),
`arcum-owner-auth-test` (owner proof binding both ephemeral session keys),
`arcum-channel-frame-test` (AEAD, sequence, byte-by-byte tamper and empty-frame checks),
and `arcum-handshake-simulation` (combined Ed25519, X25519 and authenticated request/reply exchange), plus `arcum-channel-socket-test` (real AF_UNIX SOCK_STREAM binary framing and negative transport cases).

These tests exercise cryptographic primitives only. They do not create an authenticated AF_UNIX service. The socket's original legacy handlers remain available only in `lab`; **all** legacy production RPC commands are denied, including `SESSION` and `ZERO` (T-042). Production arm remains disabled until the broker identity can be pinned before hostile root, its private key remains protected after arming, and both sides run a verified authenticated channel with encrypted commands and responses.

## Production arm

Plaintext production RPC stays denied. `arm --profile production` and the daemon proceed only when the kernel probe passes. The daemon then requires the pinned handshake before `SESSION` or `UNLOCK`. `arcum_production_owner_channel_ready()` returns true because that is the code path, not because every host is sealed. On this sandbox the probe still refuses production (`bpf-lsm` and the rest). T-059 is the guest where the probe passed and `auth-unlock` reached `KEY_HELD`.

Use `lab` for the old plaintext RPC. A mode-`0600` socket does not exclude host root. Do not use lab for a confidential workload.

## States

`UNARMED` — production probe failed. No socket.
`GATED` — daemon is up, DEK is not in memory, seal is `unsealed` on a lab profile.
`KEY_HELD` — unlock verified and the DEK is in secret memory.
`HALTED` — integrity failure or `ZERO` or `SIGTERM`. Secret page wiped. Process exited.

## Required AppArmor enforcement

The production broker now fails closed if AppArmor is unavailable, loading the `arcum-broker` profile fails, switching to that profile fails, **or** `/proc/self/attr/current` does not show `arcum-broker (enforce)`. A directory at `/sys/kernel/security/apparmor` is only a capability indicator, not proof that a broker is confined. This may cause the earlier Debian guest image, which did not install `apparmor_parser`, to refuse production until the initrd and profile are updated. Record that as a blocker, not as a production PASS.

## Disposable guest link-detach test (opt-in, may remove its own hook)

Build the existing `arcum-seal-try` target, then package it as PID 1 of a **throwaway VM** as in T-023/T-024. Add this guest kernel command-line flag:

```text
rdinit=/init console=ttyS0 secretmem.enable=1 arcum.link_detach_test=1
```

The probe logs `LINK-DETACH {...}` before its existing `RESULT {...}` line. It never detaches arbitrary host links; the exact link ID is derived from the disposable test's own loaded ptrace hook. Do **not** enable the flag when testing a shared or production host. `BPF_LINK_GET_FD_BY_ID` or `BPF_LINK_DETACH` failing is not enough to conclude that all teardown methods are prevented.

## Building and tests

```sh
make
make test-portable   # nonprivileged Ed25519/X25519/HKDF/AEAD and RPC policy tests
make test            # legacy integration / kernel-dependent red-team suite
```

`make test-portable` requires only the C compiler and `libcrypto.so.3`.
It does **not** prove a BPF LSM seal or production readiness. Ubuntu CI
is configured to run it before isolated disposable-map BPF probes, but
the previous GitHub-hosted runs failed before a runner started (T-032).
No successful portable-suite CI execution is claimed yet.

The broker dlopens `libcrypto.so.3`. Debian 12 and Ubuntu 22.04/24.04 ship it in `libssl3`. Development headers are not required.

On a host that will actually seal, install AppArmor userspace, clang, libbpf, and a kernel with `CONFIG_BPF_LSM`, BTF, and Landlock, and boot with `secretmem.enable=1` if `memfd_secret` returns `ENOSYS`. `arcum-broker arm --profile production` is the gate. On a Debian 6.1 cloud guest that passed the gate, the broker reached `KEY_HELD` and root `PTRACE_ATTACH` returned `EPERM` (T-025). Firecracker and jailer satisfied the gate by being on `PATH`; that boot did not start a microVM. This host still refuses production.

Firecracker is optional and external. `scripts/launch-firecracker.sh` exits 2 unless `firecracker`, `jailer`, `/dev/kvm`, `ARCUM_KERNEL`, and `ARCUM_ROOTFS` are all present. Jailer is mandatory. A direct Firecracker start is not the supported path.
