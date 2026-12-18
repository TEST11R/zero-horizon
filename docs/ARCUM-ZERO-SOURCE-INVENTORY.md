# Arcum Zero upstream source inventory — ZH-001

**Inspection date:** 2026-12-18
**Repository:** TEST11R/arcum-zero (private)
**Branch:** main
**Pinned upstream commit:** 8a64fd0e32a9c4b662737024da987b9be4aecc66
**Upstream root tree:** acee5935e60f11342e35e179e3066399ae9ad483
**Imported path:** zero-core/ in TEST11R/zero-horizon

## 1. Source tree and provenance

The pinned upstream tree contains **383 tracked files** and **2,080,105 bytes**:
- 36 C source files;
- 64 test files;
- 19 scripts;
- 5 documents;
- 3 enforcement files;
- 252 tryout/evidence files;
- root Makefile, README and .gitignore.

The source was cloned to a temporary host checkout using a dedicated read-only deploy key. The checkout HEAD, branch and tree metadata were verified against upstream. The original private repository was not modified.

The full source history was imported into this repository with a non-squashed Git subtree merge at commit 0c5be7ba4ec50637eddc768e6d67a1c67d26ef68. The original source commit is an ancestor of the Zero-Horizon branch. Immediately after import, the target zero-core subtree tree hash exactly matched the upstream root tree hash. A single downstream integration-only test-harness fix was then applied (see section 7); no upstream source history was rewritten.

## 2. Actual implementation shape

The source is a C11 project (GCC Makefile), not a Rust application host.

Main pieces:
- **arcum-gate**: live host/kernel capability probe. It is intended to report observed capabilities, not inferred capabilities.
- **arcum-broker**: daemon for one encrypted volume. It holds the data-encryption key in a memfd_secret mapping and serves the volume.
- **arcum-owner**: separate owner-side CLI for Ed25519 authorization, X25519 unwrap and signed broker communication. Owner private keys are meant to remain on the owner-controlled machine.
- **arcum-redteam**: root-side access probes against a live broker.
- **src/seal.c**: BPF LSM link/map setup, PID policy and arming.
- **src/landlock.c, src/apparmor.c, src/seccomp.c**: additional confinement and syscall restrictions.
- **src/secure_handshake.c, src/channel_frame.c, src/channel_socket.c**: signed owner/broker handshake and authenticated encrypted channel framing.
- **src/volume.c**: encrypted volume/index storage.
- **scripts/launch-firecracker.sh**: fail-closed Firecracker/jailer launcher. It refuses to launch without Firecracker, jailer, /dev/kvm, a measured guest kernel and rootfs.

## 3. Existing process and trust boundaries

Pinned-source observations:
1. arcum-broker is the security-sensitive daemon. Its DEK is mapped from memfd_secret; the secret FD is closed after mapping.
2. The production daemon performs the host/kernel probe and refuses the production path when required capabilities are missing.
3. The daemon creates its local broker.sock AF_UNIX stream socket and chmods it to 0600.
4. The production request handler is serve_production(). Plaintext production commands are refused; the signed owner/broker handshake is used before encrypted command frames are accepted.
5. The production startup path in src/broker.c calls arcum_seal_init(), then arcum_seal_add_pid(getpid()), then arcum_seal_arm(), followed by AppArmor and Landlock enforcement.
6. The current production startup path registers the broker PID only. src/seal.c has a PID map and an add-PID function, but the current daemon has no Mini Horizon process supervisor or tested multi-process protected-runtime lifecycle. Do not infer that another service is protected merely because the map has spare capacity.
7. The broker socket is an owner/broker protocol endpoint, not a general app-client API. The legacy arcum_rpc helper and test/lab commands must not be reused as a Mini Horizon production transport.

## 4. Existing public C surface

src/arcum.h exposes cryptographic helpers, volume operations, broker/owner handshake functions, authenticated channel framing, seal calls, and AppArmor/Landlock functions.

The inspected header does **not** define an application registry API, capability/provider API, plugin ABI, app SDK, generic provider invocation endpoint, or Mini Horizon adapter.

The upstream code should not be assumed to expose a stable cross-process interface just because it has an AF_UNIX broker socket.

## 5. Security status and exact latest evidence boundary

The upstream README and docs/HOST-TRUST-GATES.md mark the project **NOT HOST-CONFIDENTIAL**. The latest recorded T-124 checkpoint is dated 2026-11-19 and has a PARTIAL / verifier-exit-77 result, not a security PASS.

The T-124 record states that some PID-oracle and pre-held BPF-link observations improved, but:
- a non-zero signal to a live protected PID can still return EPERM;
- a fork racing the arm scan can miss the installed filter;
- the BPF-link FD scan is limited and does not prove all pre-held descriptors are revoked;
- the outer host can still read guest RAM;
- no production broker was armed in the cited tryout;
- no nested-KVM qualification was performed.

The production profile is designed to refuse startup unless KVM, secretmem, BPF LSM, AppArmor, Landlock, BTF, Firecracker and jailer checks pass. The local production gate is not a blanket proof of host confidentiality.

## 6. Build and test targets

The upstream Makefile defines:
- make test-portable: documented as requiring no KVM, BPF LSM, AppArmor, bpffs or root;
- make test-volume-integrity: separate encrypted-volume integrity regression; depends on kernel secretmem;
- make test-auth-lab: actual broker-test/owner lab path; it is not production arming;
- make test: builds all targets and runs tests/run-tests.sh.

Destructive BPF link detach/lifetime/unpin guest harnesses are excluded from normal test targets and must only run as PID 1 in a deliberately disposable guest with explicit opt-ins. They were not run on the development server.

### Results on the imported revision

- Full cross-build: **53 build targets compiled successfully** using x86_64-linux-gnu-gcc 13.3.0.
- Portable-test binary dependencies: **35 targets compiled successfully**.
- Architecture-neutral Python/shell verifier and stub suites: 14 invocations passed (16 PASS records).
- Full C test execution: **BLOCKED** on the current ARM64 host. The source uses x86 CPUID/AES-NI implementation in src/aead.c; the host has no x86 user-mode emulator. Direct native make test-portable stops at missing cpuid.h. Cross-compiled x86-64 binaries cannot execute natively on AArch64.
- Non-fatal build warnings were observed in the cross-build (duplicate _GNU_SOURCE defines, format-truncation warnings in a test, and ignored write-result warnings in disposable guest test harnesses). They did not stop the 53-target build.

No broker was started or armed. No production service or host policy was changed.

## 7. Downstream test-harness correction

The upstream tests/owner-remote-unlock-test.sh helper defined call() without forwarding additional arguments to scripts/owner-remote-unlock.sh. Its T-103 assertion therefore did not pass --require-host-confidential and failed with exit 0. The production launcher itself correctly rejects that request with exit 77 before credential access.

A one-line, downstream-only correction was committed in zero-core/tests/owner-remote-unlock-test.sh: append "$@" to the helper's command. The exact imported test then passed. The original TEST11R/arcum-zero source repository remains untouched.

## 8. Integration implications

- Mini Horizon must not be loaded into the cryptographic broker address space.
- Do not call an unsealed Mini Horizon sidecar protected. A Zero-owned protected-process lifecycle and admission contract must be designed and qualified first.
- Do not use broker.sock, legacy arcum_rpc or lab plaintext calls as a general Mini Horizon app API.
- Mini Horizon's Rust LocalRuntime/LocalClient is currently in-process only; a separate typed, authenticated app transport is still a design and implementation task.
- Arcum Horizon remains a separate standalone project and was not imported.

This inventory documents source inspection, import provenance and development-host build checks. It is not a security approval, deployment or production integration.
