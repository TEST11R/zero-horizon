# Offline V2 SDK installation and Terminal staging

For integrating an app after SDK verification, see the [client app developer quickstart](CLIENT-APP-QUICKSTART.md). This is separate from Terminal end-user enrollment.

The source SDK contains the Rust library, Cargo manifest, lockfile and toolchain pin. The installer needs Python 3.11+ and OpenSSL 3 with Ed25519. Compilation requires a populated offline Cargo cache. Use a trusted checkout and dedicated real directories under exclusive operator control. Keep public verification keys and approved version and digest pins separate from artifact delivery. Use a new prefix for every install. An interrupted install may leave an empty prefix. Inspect it and choose a fresh one.

## Prepare and check the SDK

Run the packer against reviewed source. Submit the exact output to the approved signing process for a detached raw Ed25519 signature. Independently verify the printed SHA-256 against the approved digest before use. This procedure does not establish publisher identity or make a production signing decision.

On Linux with non-executable memfd sealing and procfs, check the signed SDK without staging it:

```sh
python3 tools/sdk_bundle.py preflight "$BUNDLE" --target source-sdk \
  --public-key "$SDK_PUBLIC_KEY" --signature "$SIGNATURE" \
  --version "$VERSION" --sha256 "$SDK_SHA256"
```

The JSON scope is `verified-v2-source-sdk-only`: the signature matched the
supplied key on the exact, version-pinned archive. The archive does not attest
a source revision or publisher identity. Obtain the approved source revision,
digest and key from an independent custody record. `--target host-service`
always refuses: there is no supported standalone V2 host service package.
Neither Terminal's installer nor a provider package or V1 archive substitutes
for it. Preflight writes no SDK stage, runs no bundled code, and starts no service.
Read-only preflight requires the trusted system OpenSSL 3 at
`/usr/bin/openssl`. It uses the system OpenSSL configuration, not inherited
PATH, crypto provider or loader settings, and refuses if that fixed verifier
is unavailable or fails. This prerequisite does not change install or verify.

To prepare a new SDK archive and stage it after it has been independently signed:

```sh
python3 tools/sdk_bundle.py pack . "$BUNDLE"
python3 tools/sdk_bundle.py install "$BUNDLE" "$PREFIX" \
  --public-key "$SDK_PUBLIC_KEY" --signature "$SIGNATURE" \
  --version "$VERSION" --sha256 "$SDK_SHA256"
python3 tools/sdk_bundle.py verify "$BUNDLE" "$PREFIX" \
  --public-key "$SDK_PUBLIC_KEY" --signature "$SIGNATURE" \
  --version "$VERSION" --sha256 "$SDK_SHA256"
cargo +1.85.0 build --manifest-path "$PREFIX/sdk/Cargo.toml" \
  --target-dir "$BUILD_DIR" --locked --offline --release --lib
```

Keep build outputs outside the verified tree. Verification rejects extra entries, changed or missing files and linked files. It is a point-in-time check. It provides no runtime isolation or protection against concurrent writers.

## Check both inactive artifacts

Use Terminal's own signed lab packer and installer to stage its six binaries in a fresh prefix. The checker pins the verification modules from Terminal V4 commit `a7563bd182940c294979f164f079b25e31c9add6`. A different verifier requires a reviewed pin update. Supply the SHA-256 of the exact signed Terminal manifest, distinct from the V2 SDK digest and the V2 application manifest fingerprint.

```sh
python3 tools/verify_offline_pair.py --installers "$TERMINAL_SOURCE/installers" \
  --sdk-bundle "$BUNDLE" --sdk-prefix "$PREFIX" --sdk-signature "$SIGNATURE" \
  --sdk-public-key "$SDK_PUBLIC_KEY" --sdk-version "$VERSION" --sdk-sha256 "$SDK_SHA256" \
  --terminal-bundle "$TERMINAL_BUNDLE" --terminal-prefix "$TERMINAL_PREFIX" \
  --terminal-public-key "$TERMINAL_PUBLIC_KEY" --terminal-version "$TERMINAL_VERSION" \
  --terminal-revision "$TERMINAL_SOURCE_SHA" --terminal-manifest-sha256 "$MANIFEST_SHA256"
```

Success emits one JSON inventory record. It does not attest binary provenance, compatibility, installed OAuth registration, Ship access, backend selection, execution or closure. No service starts. An active Terminal installation is outside this check.

## Development checks

- `sh ci/check-sdk-install.sh` uses disposable signing keys and compiles the installed library. An optional pinned Terminal source path adds both signed-read modes and a final installed-tree verification.
- `sh ci/check-offline-pair.sh "$TERMINAL_SOURCE/installers"` stages synthetic Terminal bytes and a real SDK under disposable keys. It checks mismatches without executing any staged binary.

## Rehearse recovery of the release artifacts

In an isolated recovery workspace, copy in the SDK bundle and detached signature and
the whole signed Terminal bundle from backup custody. Supply the verification
keys, expected versions, revisions and digests from a separate trusted record.
Neither original installation is needed. Use the same verification command
above, but replace **both** prefix flags with `--restore-prefix "$FRESH_PREFIX"`.
The destination's existing parent must be a trusted real directory with no
unrelated writers. Keep the artifact input directories separate from the
destination. Both stages are verified and published together under
`$FRESH_PREFIX/v2` and `$FRESH_PREFIX/terminal`; a refusal never replaces an
existing prefix. After an uncertain publication, verify the two existing stages
before trying again.

The JSON scope is `cold-recovery-of-inactive-artifacts-only`. This proves that the
provided copies can recreate the two inactive artifacts without the original
installation or signing keys. It does not prove that the copies were stored
off-host, that the products can reconnect, or that SSDB data or authority can
be recovered. It does not start services, restore data, authorize cutover, or
change SSDB's generation check. Qualify those separately in the isolated pilot.

## Native-host configuration check

The source checkout's `mini-horizon-host` binary can check a native-host
configuration before any service has been installed:

```text
mini-horizon-host/1
cpu_slots=1
memory_bytes=1048576
storage_bytes=16777216
```

Run `mini-horizon-host check-config < host.conf` with the intended service
account and CPU restrictions. The small, versioned configuration accepts only
the three explicit nonzero budgets above. CPU slots must fit this process's
detected parallelism. Memory and storage values are operator-assigned admission
budgets, not measured free resources or OS-enforced quotas.

A successful check assembles the native reservation host and reports
`service_started=false`. It does not enroll an application, check persistence,
start a service, or qualify a release artifact. The binary does not accept a
serve mode until real application authority and durable startup are composed.

Trusted embeddings can separately use `inspect_startup_recovery` to report
custody work visible in a recovery plan. A missing read and a plan with no
visible records are distinct. Orphaned dispatches, uncertain outcomes, queued
rows without a new fence, and terminal rows that must be retained are all
reported separately. This diagnostic does not authenticate a snapshot,
restore a queue, or permit a service to accept work.

When both durable reads are available, `inspect_joined_startup_recovery`
also checks that the tenant/client task plan and the exact deployment's
request history match a fresh authenticated native publication supplied
by the embedding. Missing, mismatched or superseded evidence is refused;
an accepted inspection still reports custody, not readiness.

### Inspect an inactive native-host candidate

A separately built host candidate can be checked before release work. Put
only the host ELF (`mini-horizon-host`, mode 0500) and its non-secret
operator configuration (`host.conf`, mode 0400) in a private directory
(mode 0700) under operator control. Use pins supplied from a trusted,
independent record. Select the expected ELF header target explicitly:

```sh
python3 tools/check_host_candidate.py "$ABSOLUTE_CANDIDATE_DIR" \
  --target x86_64-linux --host-sha256 "$HOST_SHA256" \
  --config-sha256 "$HOST_CONFIG_SHA256"
```

This point-in-time, no-execution check verifies the named inventory, bytes
and ELF header. It does not validate configuration semantics, verify
signatures or ELF behavior, prove provenance or ABI compatibility, or
authorize installation. The owner must exclude concurrent writers. The SDK
is not this candidate, and no standalone host-service packaging support is
enabled by this check.

An unprivileged owner can add `--stage-to "$FRESH_ABSOLUTE_PREFIX"` to
copy a candidate into a new inactive directory. The prefix's existing
parent must be a separate mode-0700 directory under exclusive operator
control. The tool checks the same bytes it copies, independently verifies
the new layout and pins, syncs the staged files and publishes only by
atomic no-replace rename. Unsupported or refused publication does not
overwrite an existing prefix. Treat an uncertain durability message as a
reason to recheck the reported destination, not to retry blindly.

An older independently pinned candidate can still be inspected at its
own path. No active pointer is created or moved, no service or state is
restored, and no signature or approval is inferred.

To prepare an explicitly chosen previous candidate beside the current
reference, pass the previous candidate as the positional directory and its
pins as `--host-sha256` and `--config-sha256`. Add `--stage-to` with a fresh
prefix, and supply the separate inactive `--current-reference`,
`--current-host-sha256`, and `--current-config-sha256` from the custody
record. Both candidates must have the selected ELF target and different
pinned bytes; a config-only difference is allowed. The tool verifies both
and rechecks the current reference before publishing the inactive copy.
The receipt records this explicit preparation intent, not a rollback
decision, evidence of what is actively serving, or release approval.

The disposable `tools/rehearse_host_update.py` harness takes two independently
pinned host builds and gives each a distinct synthetic configuration. It
checks update and previous-release staging, rejects mismatched binary/config
pairs for both the candidate and the current reference, and verifies that
test selection and synthetic state survive those refusals. It neither
executes either host nor restores production state.

For local host-binary reproducibility evidence, run
`sh ci/check-reproducible.sh` with the pinned Rust 1.85 toolchain and populated
offline Cargo cache on supported Linux. In two fresh source/build directories
it checks the copied input inventory before and after building and compares the
release host binary, library and provider example byte for byte. Both host ELF
headers must match the native Rust target. The output records the target and
input/artifact digests. It does not execute the host or example, sign anything,
attest a source revision, or establish cross-toolchain or service readiness.

To also validate the exact pinned non-secret configuration with the native
parser, pipe the verified snapshot into a **separately trusted local** host
preflight binary, not the candidate you are inspecting. For example, in Bash:

```sh
set -o pipefail
python3 -B tools/check_host_candidate.py "$ABSOLUTE_CANDIDATE_DIR" \
  --target x86_64-linux --host-sha256 "$HOST_SHA256" \
  --config-sha256 "$HOST_CONFIG_SHA256" --pipe-verified-config |
  "$TRUSTED_LOCAL_HOST_PREFLIGHT" check-config-pinned "$HOST_CONFIG_SHA256"
```

This special pipe mode does not stage files or emit a JSON receipt; it sends
only the verified configuration bytes to the pipe. The trusted parser
independently verifies those bytes against the approved config digest before
applying the native syntax rules. Do not use candidate-provided executables
as the parser. This does not test resource availability, authority, recovery,
or service readiness, and it does not start the candidate.

For an additional check on the intended native host, use the same pipeline
with `check-native-pinned` instead. The trusted preflight verifies the same
configuration bytes before checking whether the configured CPU slots fit the
current process environment. This is not a reservation or validation of
physical memory, disk capacity, durable recovery, authority, or service readiness.

The checker also reopens the named directories without following links at
the relevant completion or publication boundary. It refuses a replaced
source, current reference, or destination parent before publication. If
the named destination cannot be confirmed afterward, it reports an
uncertain outcome and retains the verified copy for inspection. This is
still a point-in-time check; keep custody under exclusive operator control.

### Verify the compile-only SSDB restart archive

Use the V2-owned verifier and the archive SHA-256 from independent build
custody, not a digest supplied by the archive itself:

```sh
python3 -B ci/verify-ssdb-restart-checks.py "$RESTART_TAR" \
  --archive-sha256 "$TRUSTED_ARCHIVE_SHA256" --rust-host x86_64-unknown-linux-gnu
```

This checks the exact three-case inventory, compiler target, pinned SSDB
source-manifest digest and executable digest without extracting or starting
anything. It does not establish runtime ABI compatibility, socket support
or a passing restart. Use the existing restart suite only on an eligible
disposable host; the archive inspection is not service-restart evidence.
