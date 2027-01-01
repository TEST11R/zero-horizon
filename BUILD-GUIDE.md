# Zero Horizon Build Guide

**Repository:** `TEST11R/zero-horizon`  
**Working branch at publication:** `work/project-status-sync`  
**Planning revision:** 2026-12-24  
**Purpose:** Reproducible instructions for building and checking the source currently present in this repository.

This guide separates the buildable code that exists today from planned Zero Workload integration. It does not claim that both operating modes, a standalone Zero Workload daemon, or a production deployment are already implemented.

**AI work, NOT RELEASE, not independently reviewed by a human specialist.** The 2026-12-24 Zero Workload crate notes below describe implemented source and tests, not a release.

## 1. Product and source layout

Zero Horizon is one platform with two operating modes:

| Component | Responsibility | Source location / present state |
|---|---|---|
| **Mini Horizon V2** | App, Action and Work Module registries, capability/provider catalogues, templates/SDK, scheduling and orchestration | `components/mini-horizon/`; Rust component with a documented build/check script. In-memory Action and Work Module registries, template scaffolding and the Host OS invocation path are in source. Durable Auth/SSDB governance remains open. |
| **Zero Workload** | Common workload execution/lifecycle contract: spawn, query, stop, process identity, receipts, deadlines and cleanup | `components/zero-workload/`; library crate, not a daemon. Mini Horizon V2 depends on it by path. |
| **Zero Security Core** | Privileged security authority: policy, measured admission, key custody, sealing, revocation and protected lifecycle | Imported C source under `zero-core/`; builds through its Makefile |

The two planned execution backends belong to Zero Workload:

- **Host OS backend:** without Zero OS; host-managed controls only, with an explicit reduced security profile.
- **Zero-native backend:** with Zero OS; requests measured admission and lifecycle operations from Zero Security Core.

**Important:** The CP167 measured workload dispatcher was reported as a local commit in a separate Zero App/Zero Core checkout. It is not yet independently reconciled into this repository's `zero-core/` source. There is no honest all-in-one Zero Horizon build target until that source and the Zero Workload integration are actually present.

Arcum Horizon is a separate repository and product. It is not a component of this build.

## 2. Repository checkout and preflight

Use Linux for the complete documented checks. From a fresh machine:

```bash
git clone --branch work/project-status-sync \
  https://github.com/TEST11R/zero-horizon.git
cd zero-horizon

git status --short
git branch --show-current
git rev-parse HEAD
git log -5 --oneline --decorate
```

For an existing checkout, inspect local changes before synchronizing. Do not discard, reset, clean, stash over, or overwrite another builder's work. Fetch first, inspect the branch and status, then fast-forward only when the worktree is safe to update:

```bash
git fetch origin
git status --short
git log --oneline --decorate --graph -12
```

If the working tree is dirty, preserve and inspect those changes before proceeding. Never force-push or rewrite shared history.

## 3. Toolchain

### Mini Horizon V2

The repository pins Rust and Cargo **1.85.0** in `components/mini-horizon/rust-toolchain.toml`. The CI/check script requires that exact version and the `rustfmt` and `clippy` components. It also invokes Python 3.

With rustup installed:

```bash
rustup toolchain install 1.85.0 \
  --component rustfmt \
  --component clippy
rustup default 1.85.0
rustc --version
cargo --version
python3 --version
```

The expected Rust and Cargo version is 1.85.0. The project check script fails if a different Cargo/Rust version is selected.

### Zero Security Core

The Zero Core Makefile uses a C11 compiler (normally GCC), GNU make and Linux system tools. Some guest qualification scripts additionally need QEMU, cpio, gzip and host-side AppArmor tooling. The signed-manifest guest runner additionally checks for `mkfs.ext4` and `truncate`.

Do not install privileged hooks, arm Zero on the ordinary development host, or assume that a successful compiler run validates kernel security.

## 4. Build and test Mini Horizon V2

The component README specifies a one-time locked dependency fetch followed by its offline check script.

```bash
cd components/mini-horizon

# One-time dependency fetch; requires access to the configured package registry.
cargo fetch --locked
cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml

# Formatting, strict Clippy, full locked/offline Rust tests,
# Python template tests, SSDB restart-evidence verifier tests,
# and optimized locked/offline release build.
sh ci/check.sh
```

The script performs these checks in order:

1. exact Rust/Cargo 1.85.0 toolchain check;
2. Zero Workload fmt, clippy, tests and release build;
3. `cargo fmt --all -- --check`;
4. `cargo clippy --locked --offline --all-targets --all-features -- -D warnings`;
5. `cargo test --locked --offline --all-targets --all-features`;
6. client-app template/generator tests;
7. SSDB restart-evidence verifier tests;
8. `cargo build --locked --offline --release`.

Optional Linux reproducibility check:

```bash
sh ci/check-reproducible.sh
```

This compares the configured fresh release build paths. A successful Mini Horizon check validates the Rust component and its included tests/fixtures; it does **not** prove a real provider process is isolated, an enrolled canonical SSDB service is available, production Auth/AMF is connected, or Terminal V4 is live.

Return to the repository root after the check:

```bash
cd ../..
```

## 5. Build and test Zero Security Core

From the Zero Horizon repository root:

```bash
# Build the Zero Core targets and run its source-custody build check.
make -C zero-core -j2 all

# Run the portable regression suite; this is the documented
# non-privileged baseline before guest or host qualification.
make -C zero-core -j2 test-portable
```

The Zero Core README also describes `make` and `make test` for its broader local test path. Do not treat the broader target as interchangeable with `test-portable`: privileged BPF, kernel, guest and host-dependent tests can have environment requirements or return BLOCKED/NOT RUN. Inspect the target and environment before running privileged tests.

A build or portable-test pass is only software evidence for the checked source and environment. It is not a production-arming, host-root confidentiality, KVM, Firecracker, TPM, hardware or provider-security qualification.

## 6. Guest qualification — only with the exact pinned inputs

The repository contains AArch64 QEMU guest runners. They accept explicit kernel, rootfs-template and output paths; they do not discover or download the correct kernel/rootfs for you.

### Broker/owner recovery guest

```bash
zero-core/scripts/run-broker-owner-e2e-guest.sh \
  /absolute/path/to/pinned-kernel-image \
  /absolute/path/to/rootfs-template \
  /absolute/path/to/new-evidence-directory
```

The script defaults to three fresh QEMU runs. It can be configured through the environment variables documented in the script (including `QEMU_SYSTEM_AARCH64`, `E2E_RUNS` and `E2E_RECOVERY_SEED`). The recovery seed accepts `fresh`, `armed` or `corrupt`. Use only a disposable evidence directory and the intended pinned guest inputs.

### Signed-manifest broker/owner guest

```bash
zero-core/scripts/run-broker-owner-manifest-e2e-guest.sh \
  /absolute/path/to/pinned-kernel-image \
  /absolute/path/to/rootfs-template \
  /absolute/path/to/new-evidence-directory
```

This runner also builds the required guest tools, creates a disposable ext4 fs-verity image and runs the signed-manifest/LOCK guest acceptance. It requires the additional host tools checked by the script.

**Do not substitute an arbitrary distro kernel and call it equivalent.** Record exact kernel package/build, architecture, QEMU version/mode, rootfs-template identity, commands, outputs and exit codes. QEMU TCG evidence is emulated guest evidence, not native hardware/KVM qualification.

## 7. Zero Workload build status

Zero Workload is the mode-neutral execution/lifecycle boundary between Mini Horizon V2 and the execution backend. The current source assigns it:

- common typed spawn/query/stop semantics and receipts;
- task/process identity and generation handling;
- deadlines, termination, cleanup and retry semantics;
- Host OS backend for Host OS mode;
- Zero-native measured backend for Zero OS mode, delegating protected admission/control to Zero Security Core.

At the time this guide was added:

- Mini Horizon V2 has a source tree and a documented Rust build/check path.
- Zero Security Core has a source tree and a documented Makefile build/test path.
- Zero Workload now exists as the library crate `components/zero-workload/`. It is not a daemon.
- `components/mini-horizon/ci/check.sh` checks Zero Workload and Mini Horizon V2 together.
- CP167 (`0fba671`) remains an owner-supplied external source handoff. Until that commit and its evidence are recovered, the Zero-native backend stays fail-closed.
- Host OS mode is implemented as a host-managed backend. It does not claim Zero-protected guarantees.

Zero Workload check commands, from the repository root:

```bash
cd components/zero-workload
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline --all-targets --all-features
cargo build --locked --offline --release
```

## 8. Recommended full-repository verification sequence

Run from the repository root, and record each result independently:

```bash
# 1. Mini Horizon V2 and Zero Workload
(
  cd components/mini-horizon
  cargo fetch --locked
  cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml
  sh ci/check.sh
)

# 2. Zero Security Core
make -C zero-core -j2 all
make -C zero-core -j2 test-portable

# 3. Repository diff and source hygiene
git status --short
git diff --check
git diff --stat
```

Only run guest qualification after obtaining and verifying the exact pinned kernel/rootfs inputs. Do not state that a full Zero Horizon build passed unless all currently implemented components have been checked and any missing component or skipped gate is stated clearly.

## 9. Evidence and checkpoint discipline

For every meaningful build increment, record:

- repository and branch;
- source commit SHA and relevant upstream provenance;
- host OS, kernel, architecture, compiler/toolchain and QEMU mode/version;
- exact commands and exit codes;
- test counts, failures, skipped tests and blocked prerequisites;
- evidence directory and SHA-256 manifest;
- what the run proves and what it does not prove;
- next measurable acceptance criteria.

Append actual test attempts to `checkpoints/TRYOUTS.md`. Update `checkpoints/LATEST.md` only when a Zero-Horizon-specific checkpoint has been genuinely produced. Preserve historical checkpoint entries. Keep external Zero App `CP` numbers distinct from this repository's `ZH-CP` sequence.

## 10. Action Registry, Work Module Registry and App Template status

The App Template exists because every application must join the same Zero Horizon platform contracts. A generated app is expected to declare its stable identity, exported actions, owned/consumed Work Modules and required capabilities, then use the Mini Horizon SDK to register descriptors and invoke authorized work. Product-specific domain code remains app-owned; reusable Work Modules and providers are shared through platform registries.

Current source includes:

- `components/mini-horizon/src/registry.rs` client, capability and provider catalogues.
- Distinct in-memory Action Registry (`src/action_registry.rs`) and Work Module Registry (`src/work_module_registry.rs`).
- Generated `actions/action-catalog.toml`, `work-modules/module-catalog.toml`, action/module source stubs and contract tests.
- SDK helpers to register/inspect descriptors, invoke with an idempotency key, observe scoped task results and request cancellation.
- An invocation path through capability/provider binding, grant re-check and Zero Workload Host OS execution. Zero-native mode remains fail-closed.

These registries are covered by the Mini Horizon check script. They are in-memory catalogues, not durable production governance. Canonical Auth, SSDB persistence and live Zero-native dispatch remain open.

Use [the Action and Work Module Architecture](docs/ACTION-AND-WORK-MODULE-ARCHITECTURE.md) for the data model, invocation chain, template output and remaining acceptance criteria.

## 11. Build safety rules

- Do not run privileged sealing/arming commands on a normal host as part of a build check.
- Do not use real owner keys, production credentials, live provider data or production SSDB data in test evidence.
- Use disposable VMs, guest images and evidence directories for destructive or privileged qualification.
- Do not weaken kernel checks, skip failed tests, downgrade security modes silently or misreport an inconclusive test as PASS.
- Do not install services, deploy, change production data, merge to `main`, or publish a release from this guide.
- Never overwrite another builder's work or force-push.

### Terminal V4 installer reruns

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Set CARGO_HOME and RUSTUP_HOME explicitly for nonstandard Rust locations.
The installer also recognizes an existing .cargo/bin/rustup on PATH and
its sibling .rustup/toolchains. Both ordinary pinned cargo versions are invoked
through rustup when available. A standalone compatible Cargo remains supported.
The separate optional AMF native Auth qualification requires exact stable Rust/Cargo
1.95.0 for its pinned canonical Auth dependency; see `integrations/amf-upstream/README.md`.
This does not change the normal Mini Horizon 1.85, Terminal 1.89 or external-auth build pins.

The launcher prefers the existing internal loopback pair 18792/18793 on
fresh hosts and can use 18790/18791 when free. Existing bridge.json and
admin.json binds and service drop-ins must agree. Conflicts fail closed.
Linux /proc visibility for the service's own listener descriptors is required.
The public TLS ports remain 39444 and 39445.

The built-in Terminal app install uses --ensure-enrolled. Existing seeds
require authenticated ZHIP and an exact match of the app's registered action
IDs, publisher, tenant, capabilities and modules. This leaves grants and MCP
settings unchanged. A partial installation needs review before retrying.
The check verifies registration only, not execution or grant validity.

Run python3 -B integration/test_terminal_install.py for disposable launcher
and installer checks. Live service and authenticated browser tests are separate.

### HostFacts on newly provisioned Terminal V4 servers

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Fresh local server bindings pair the existing resource-scoped InventoryRead
grant with a fourth execution policy. The four-policy profile requires
FilesRead, FilesWrite, TerminalOpen and InventoryRead, with HostFacts as
the only supported inventory tool. The registry rechecks this constraint
at dispatch resolution. All membership, ceiling, device, grant, mode and
lease checks still apply. Candidate is a discovery status only.

From apps/arcum-terminal-v4, run the following local checks.

    cargo test --release --locked --offline -p arcum-store --lib host_facts
    cargo test --release --locked --offline -p arcum-zh-host --bin arcum-zh-host host_facts

Existing three-policy bindings are preserved on restart. Updating them
requires an authorized revision-checked binding change with current scope.
Do not delete or recreate state to force provisioning. The local test uses
the integrated libssdb adapter and synthetic observations. Signed-in
execution and a Zero Workload receipt must be checked separately.

### Historical signed Host OS owned-process exit observation

AI work, NOT RELEASE, not independently reviewed by a human specialist.

`observe_owned_exit` is an authenticated ZHIP read of a **durably recorded**
owned-process observation. It requires the exact enrolled app and task ID;
readiness, legacy receipts without signed evidence, unconfirmed restart
reservations and foreign/re-enrolled app identities are refused. The Rust SDK
requires the independently pinned runtime authority public key and the exact
expected `OwnedExitBinding`; the signature covers the invocation/input digest,
owner, task/attempt, policy generation, admission and execution fingerprints,
process identity and observed outcome. Old standalone clients may continue to
use `observe`, but must not interpret its string events as signed authority.

The signed scope is `host_managed_owned_process_only_descendants_unconfirmed`.
It explicitly does **not** establish descendant containment, Zero OS security,
a current grant, or Terminal lease closure. Consumers must retain pending leases
until a separate independently qualified descendant closure contract exists.
No trust key is learned from the response itself. This change does not provision
an authority key for Terminal or enable live slot recovery.

Focused disposable verification from `components/mini-horizon`:

    cargo test --release --locked --offline --test owned_exit -- --nocapture
    cargo build --release --locked --offline

The local authority and real worker fixture are not canonical Arcum Auth or
SSDB GRID qualification; authenticated live IPC is a separate gate.

### Terminal helper operation routing

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The installed Terminal-specific helper is selected only by the runtime after
an enrolled `arcum.terminal.v4` / `arcum.official` action grant matches its exact
capability, operation, module and typed `zh_op` payload. A read grant cannot
select a write, deletion, or PTY action. Unknown/malformed/duplicate operation
selectors fail before a work directory or reservation is created. The runtime
passes the worker a fixed `--terminal-op` selector; the worker checks input again
before invoking the helper. Other applications continue using their own generic
worker path, even when the Terminal helper is installed. This is not a generic
provider extension contract, independent filesystem authority, descendant
containment, or canonical Auth/GRID qualification.

Run the existing `owned_exit` release test and `--lib` tests to exercise the
route fence, real worker delegation, and the separately scoped Console receipt.

### Host OS Terminal helper descendant lifecycle

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The Host OS Terminal wrapper enables Linux child subreaping before spawning the
already-authorized helper. Normal success waits for adopted children to be reaped
and kernel `ECHILD`, with a bounded two-second post-helper wait. Failure or
incomplete reaping returns nonzero; it does not manufacture a successful close
or signal unrelated processes. Zero-native launches keep their existing
authority path. The historical signed owned-process exit remains explicitly
`descendants_unconfirmed`: a same-UID wrapper's ordinary successful exit is
not an independently qualified containment attestation. Terminal lease recovery
and live authenticated browser qualification remain gated.

### Trusted Terminal workspace root

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The installed Terminal helper's authorized route now requires its workspace
argument to match the runtime-owned workspace root exactly. The default is
`<runtime data-dir>/workspaces/default` (under the resolved data directory),
matching the normal installer and Terminal launcher. An operator using a
custom Terminal launcher workspace must also configure the same absolute root
on the Mini Horizon runtime using `--terminal-workspace PATH` at startup.
Root `/`, relative paths, parent traversal and mismatched or duplicate
workspace fields fail closed before launch. No ZHIP caller can change this
configuration. The helper continues opening directories without following
links; the check is a local routing fence, not independent host UID isolation,
full PTY confinement or authority to access arbitrary server files.

### Optional distinct-UID Terminal IPC path (Host OS lab)

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The default same-UID deployment is unchanged and does not prove independent
runtime signing-key custody. An independently administered Host OS lab may
start Mini Horizon with `--terminal-peer-uid UID --terminal-peer-tenant ID`
together. The UID must be a distinct, non-root service identity and the tenant
must be valid. The runtime-owned Unix socket is restricted to mode 0660 in
this opt-in configuration. Its group must already be provisioned specifically
for the two authorized services; other group members still fail the exact
kernel peer UID check. The separate peer can authenticate only the enrolled
`arcum.terminal.v4` / `arcum.official` client for that tenant and only invoke,
read/cancel its own tasks, issue its existing scoped action-grant request and
read historical owned-process exits. Enrollment, registration and unrelated
operator actions remain unavailable on that peer. Existing Ed25519 application
handshake and runtime grant/resource checks still apply. Zero OS startup does
not accept this Host OS peer option.

This code does not create users, change existing service ownership, expose
runtime.seed, configure group membership, alter existing filesystem ACLs or
install a new service. An operator must provision distinct UID and private
app credential custody, a suitable socket group, and an independently pinned
runtime public key for Terminal. Keep the runtime signing seed inaccessible
to the Terminal service; never share the data directory to solve socket access.
No live installation or cross-UID handshake was exercised in the disposable
sandbox. Descendant containment and actual independent closure remain separate.

### IPC runtime startup collision handling

The runtime refuses to start while the configured Unix socket path is
occupied, including regular files, directories, symlinks and sockets. It
never unlinks the path to take over an existing listener. The kernel bind
remains the final collision check and activation success status is published
only after the runtime has bound its own socket. The normal systemd
`RuntimeDirectory` lifecycle provides a fresh directory on service restart.
For manual lab execution, use a private, unused runtime directory; if a
stale socket remains, have its owner verify the prior service is stopped
before clearing the stale entry. Never remove an unrelated or live socket
as a startup workaround. This guard does not provide a general duplicate
state-directory lock or establish cross-UID custody.

### Managed installer readiness

The managed installer now waits for the Mini Horizon runtime's post-bind
status, an actual socket entry, an active service and the matching systemd
MainPID. Status must describe the current requested activation mode and
exact configured IPC/state/CP167 paths. A forced Zero OS installation
cannot accept a Host OS status; failed readiness exits nonzero (3 for a
forced Zero OS timeout) before downstream panel or Terminal startup.
Terminal enrollment must succeed with the existing exact identity check,
and runtime readiness is checked again before Terminal startup and before
reporting installation success. The `--no-systemd` path only stages
binaries/configuration and reports pending activation for a fresh state.
This gate is not a signed-in browser check, native kernel qualification,
independent key custody or a guarantee of future service availability.
