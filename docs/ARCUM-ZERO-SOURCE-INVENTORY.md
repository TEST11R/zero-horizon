# Arcum Zero upstream source inventory — ZH-001

**Inspection date:** 2026-12-18
**Repository:** TEST11R/arcum-zero (private)
**Branch:** main
**Pinned source commit inspected:** 8a64fd0e32a9c4b662737024da987b9be4aecc66
**Source tree SHA:** same as pinned commit; recursive tree response was not truncated.
**Local checkout in Zero-Horizon:** not yet present. This inventory was read from the pinned GitHub source tree and selected exact files; it is not a local build or test.

## 1. Tree inventory

The pinned upstream tree contains **383 tracked files**, approximately **2,080,105 bytes**, across:

| Top-level location | Files | Purpose |
|---|---:|---|
| .github/ | 1 | BPF regression workflow |
| .gitignore | 1 | Ignore rules |
| Makefile | 1 | C builds and test targets |
| README.md | 1 | Project checkpoint and historical test record |
| docs/ | 5 | Architecture, threat model, arming, objects and host trust gates |
| enforcement/ | 3 | AppArmor profile, BPF LSM program and policy manifest |
| scripts/ | 19 | Firecracker/jailer launch, owner remote operations and evidence verifiers |
| src/ | 36 | C implementation |
| tests/ | 64 | C/Python/shell tests and fixtures |
| tryouts/ | 252 | Historical test logs, guest serial output, recipes and evidence |

The complete upstream source and tryout ledger remain in the original private repository. The unified repository does not yet contain this source snapshot; importing it locally requires read-only SSH access to the private upstream.

## 2. Actual implementation shape

The source is a C project (C11/GCC Makefile), not a Rust application host.

Main pieces described by the upstream architecture:

- **arcum-gate**: live host/kernel capability probe. Its output is intended to report observed capabilities, not inferred capabilities.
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
5. The production startup path shown in src/broker.c calls arcum_seal_init(), then arcum_seal_add_pid(getpid()), then arcum_seal_arm(), followed by AppArmor and Landlock enforcement.
6. The current production startup path registers the broker PID only. src/seal.c has a PID map with a maximum of 64 entries and an arcum_seal_add_pid() function, but the current daemon has no Mini Horizon process supervisor or tested multi-process protected-runtime lifecycle. The arming code also carries a g_last_protected_pid special case and performs a global existing-task sweep. Do not infer that an additional service is protected merely because the map has spare capacity.
7. The local broker socket is an owner/broker protocol endpoint, not a general app-client API. The legacy arcum_rpc helper and test/lab commands must not be reused as a Mini Horizon production transport.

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

## 6. Build and test targets recorded upstream

The README says the repository uses make and make test.

The Makefile additionally defines:
- make test-portable: explicitly documented as requiring no KVM, BPF LSM, AppArmor, bpffs or root. This is the first safe baseline target to run after the source checkout is imported.
- make test-volume-integrity: separate encrypted-volume integrity regression; depends on kernel secretmem.
- make test-auth-lab: runs the actual broker-test/owner lab path; it is not production arming.
- make test: builds all targets and runs tests/run-tests.sh.

Destructive BPF link detach/lifetime/unpin guest harnesses are explicitly excluded from normal test targets and must only run as PID 1 in a deliberately disposable guest with their explicit opt-ins. Do not run those on the development server.

**No Arcum Zero build or test was run in the new Zero-Horizon workspace during this inventory.** That requires the exact source checkout and a recorded toolchain/dependency baseline.

## 7. Source import status

- Exact upstream revision and complete Git tree were verified read-only through GitHub.
- The original private arcum-zero repository remains untouched.
- No source files have yet been copied into zero-core/.
- A dedicated SSH deploy key has been generated on era for **read-only** access to this upstream repository. Add its public key as a read-only deploy key to TEST11R/arcum-zero before the history-preserving local checkout/import.
- Do not enable write access for this source key. The existing zero-horizon write key is separate.

## 8. Immediate next work

1. Establish read-only SSH access and clone the exact arcum-zero/main source into a temporary checkout.
2. Verify source HEAD, ancestry, clean worktree, file hashes and upstream test instructions.
3. Run make test-portable first; record actual compiler, dependencies, command, counts and failures. Do not run destructive guest harnesses.
4. Only after that baseline, integrate the source history-preservingly under zero-core/ in the unified repository.
5. Implement Mini Horizon integration as a separate ZH-owned design and code path. Do not change the upstream original repository.

This inventory is a source review. It is not an integration, a security approval, a deployment or a test pass.
