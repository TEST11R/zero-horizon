# Optional canonical AMF composition of the Terminal host

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This builds the existing arcum-zh-host executable with the canonical Mini
Horizon V2 AMF consumer. The standard Terminal build is unchanged in scope:
it does not resolve the private AMF graph and has no AMF upstream.

## Trusted configuration

Build with Rust 1.89 and authenticated access to the pinned dependencies:

```sh
cargo build --locked --release
cargo test --locked -- --test-threads=1
```

An operator must provision the canonical SSDB connection and catalogue
externally. This composition does not create a table, mint authority or
configure a destination. In addition to existing host configuration, set:

- ZH_AMF_TENANT (exactly matches ZH_TENANT)
- ZH_AMF_ROUTER (canonical router identifier)
- ZH_AMF_SHIP (existing enrolled Ship UUID)
- ZH_AMF_TABLE (pre-enrolled canonical table name)
- ZH_AMF_CONNECTION_FILE (absolute path to a private, regular, single-link
  mode 0600 connection file)

The connection descriptor belongs to the trusted operator, not the client.
`arcum-zh-host --check-amf` opens the descriptor and reads a fresh canonical
catalogue; it does not start listeners or confirm the enrolled Ship.
Normal startup additionally checks the enrolled tenant and Ship and attaches
the factory to the existing host before starting its listeners. Startup
errors never fall back to the default host authority.

This is a scoped discovery-only composition. It uses the existing native
session/Ship identity resolver and preserves both existing native runtimes.
Destination is absent; invocation remains denied even with a valid Guard
grant. ANP remains closed. Neither preference settings nor this binary
constitute provider qualification or authorization to deploy.

## Evidence and remaining gates

On a disposable x86-64 Linux workspace, Rust 1.89, locked offline builds with
local source replacement for the exact Git revisions of canonical AMF
a71d5aa57d01c752aba6074050e9cb1c13415643 and V2
c296b5dc87684bd14bf000923942dccf0661e3c6: the standard host compiled,
the optional host passed 12 existing host tests and two binary startup
refusal tests. Missing/unsafe/invalid connection descriptors failed before
provisioning or listening; restarting without canonical storage stayed
closed. Three consumer tests passed, including independent factory
construction and replay refusal using the same in-memory canonical Guard.
The separate actual HTTP fixture passed authenticated discovery, wrong
Ship/pilot, revoked/expired session, spoof and replay rejection.
The AI workload consumer passed its three existing tests. Consumer and AI
workload passed strict Clippy. These results are not live SSDB, actual
process-restart authority persistence, ARM64, protected native or production
qualification.

A positive startup on real, enrolled canonical storage; independent
destination authority, live browser acceptance, canonical ANP transport,
actual model/provider qualification, installer/signature and live recovery
remain open. No deployed service or panel was changed.

The optimized optional host build also passed (SHA-256
6b3793a42cc15e853a138a5bbe0e208f3b3fff318de94aac18d57f2a88734269).
The optional host strict Clippy command remains non-green: existing shared
provision/runtime/ZHIP code triggers two clone-to-slice warnings, a
nine-argument invocation warning and a test initializer warning. Those
unchanged modules are not modified by this composition checkpoint.

### Single canonical storage handle follow-up

All four composition lockfiles now pin V2
e1fb3b8fb0ec48342abbadc169d40684e11c8732. The canonical port opens one enrolled
table and shares that exact handle across Guard, services and catalogue.
The previous three descriptor openings could bind to different storage
identities if the descriptor changed midway. The new implementation does
not cache authorization or relax any check. The upgrade regression also
demonstrates that legacy unscoped metadata does not confer qualification on
a new scoped provider. Live legacy retirement and real canonical storage
validation remain operator-controlled gates.

The follow-up reran the three consumer tests, three AI workload tests,
strict Clippy for both, the two optional host binary startup refusal tests
and optimized host build, all passing. The original 12 existing host unit
tests are prior-checkpoint evidence, not rerun for this pin-only change.

The actual isolated HTTP fixture was rebuilt with this same pin and passed
authenticated discovery, wrong Ship/pilot, revocation, expiry and replay
checks. The optimized optional host SHA-256 is
79e9675e3b01ccd3328928a6371c5fd9c5efe53fbbc3ced610bf2e28424b2164.
The tests used disposable x86-64 Linux, not ERA or live canonical SSDB.

### Actual ARM64 Terminal + native canonical SSDB on ERA

All four Zero composition manifests and locked dependencies now pin
Mini Horizon V2 4b79b000835cc84a01c6c8a5a068a22e679b6ccc. The
ARM64 optimized optional host built from this pin, SHA-256
a2ea03661bfee46639512133ce9f3ecc0dfae7d149b1cf7a5f64887f0f3c004c.
The two binary startup refusal tests, three consumer tests and three AI
workload tests passed; consumer and AI strict Clippy passed on Rust 1.89.
Previous optional host strict Clippy evidence remains as noted above.

The additional `tests/native_host_ssdb.py` fixture runs the real optional
host against an actual freshly enrolled canonical native SSDB table. The
runner requires a dedicated network namespace with loopback enabled,
non-root uid, trusted private parent directory chain, exact V2 source
and explicit SHA-verified executable identities. It creates only temporary
synthetic state, no live database or host runtime socket. Supply:

- AMF_V2_SOURCE (verified clean source of 4b79b000)
- AMF_HOST_BIN and AMF_HOST_SHA256 (release host just built)
- SSDB_BIN and SSDB_SHA256 (qualified disposable test engine)
- AMF_OUTER_NETNS (namespace identity before entering the isolated one)
- AMF_PRIVATE_TEST_PARENT (root or test-user-owned full private directory
  chain, not /tmp or /var/tmp)

In the actual ERA ARM64 run, default /var/tmp was correctly refused by the
native Bridge's private configuration ancestor validation. Moving the
*new disposable fixture* into a trusted mode-0700 parent under
/var/lib/sentinelx resolved this without weakening validation. The actual
native configured host and both listeners then started. The positive
authenticated HTTP AMF status call returned canonical revision 7 and a
scoped catalogue digest. Wrong token, wrong router and wrong Ship were
refused; unqualified destination calls stayed closed. After stopping both
the host and the enrolled SSDB engine, the independent native check and
reopened actual host returned the same catalogue digest. Both seed/check
native phases passed (4.37s and 1.23s).

Observed acceptance marker: REAL-TERMINAL-AMF-NATIVE-SSDB-RESTART-PASS.
No new external listener, live panel, live data, real browser login,
cross-host ANP, destination authorization or inference was qualified by
this test. AI work, NOT RELEASE, not independently reviewed by a human
specialist.

The rebuilt ARM64 HTTP lab using the same V2 pin separately passed
authenticated Terminal dispatch against the canonical in-memory fixture,
including wrong Ship/pilot, revocation, expiry and replay refusal. It
is not a production destination grant. All of these tests ran in private
network namespaces with no exposed new ports.

### Checked binary staging and normal TLS launcher acceptance

`scripts/stage-terminal-host.py` is a non-privileged build and staging
utility, not an installer or release signer. It requires an explicit
`--mode default|amf`, a clean exact source checkout, a separate target
directory with a recorded variant marker, and a new staging prefix.
The AMF mode selects `integrations/amf-upstream/host/Cargo.toml` and the
exact `zero-horizon-amf-terminal-host` Cargo package. The default mode
selects the existing Terminal workspace and `arcum-zh-host` package.
A Cargo executable event identifies the selected artifact; the staged
binary and original launcher/proxy scripts are hashed into a build receipt.
Cross-variant target reuse and optimized Python are refused. The receipt
explicitly carries release_signed=false and activation_authorized=false.

Example, only in a disposable development workspace with the pinned
dependency graph available (never point the stage at a live prefix):

```sh
python3 integrations/amf-upstream/host/scripts/stage-terminal-host.py \
    --source "$CLEAN_SOURCE" --mode amf --target "$AMF_TARGET" \
    --stage "$NEW_STAGE"
```

On ERA the AMF selection built/staged the same independently verified ARM64
host SHA a2ea03661bfee46639512133ce9f3ecc0dfae7d149b1cf7a5f64887f0f3c004c,
from exact source 79d572a208c1a4afa77e2c9ca0cb8b18a86a550e, tree
1a717cb8bc098023f19776eede40e834d08b5a3c. The staged manifest SHA
5adbd1edd4c6b0cd65d04d990e44276e0a5a6bfb8f7b9ee908c5f189ed7fd735,
lock SHA 0b37ea346229540746be9bf02800902fd29b26bf8de7f05291792a71c4545e2e,
and original launcher/proxy identities were recorded. The current
`native_host_ssdb.py` test accepts AMF_STAGED_PREFIX to select that
receipt-verified binary and the existing untouched normal
`zero-horizon-terminal-v4` + TLS proxy launchers. The same native restart
acceptance passed over real HTTPS 39444 inside a private network namespace,
using only a synthetic test certificate and test account. Native seed/check
passed (2.75s/1.28s), exact catalogue digest survived, wrong token/Ship/router
and unqualified destination refused. Marker:
STAGED-NORMAL-LAUNCHER-HTTPS-PASS.

This closes staged manifest selection and the normal launcher execution
proof for the AMF mode. The default full installer still selects the
standard host; an explicitly authorized AMF enrollment/configuration and
trusted installation signature/rollback gate are required before changing
that live selection. No default installer, production service, live
panel or owner key was changed, and the HTTPS test was not a real browser.

### Installer build-only dispatch

The normal installer now also accepts an **explicit build-only** variant
selection, before any package installation, privilege elevation,
configuration, enrollment or systemd step. Example from a clean
development checkout and with the exact dependency cache:

```sh
bash install.sh --repo-dir "$CLEAN_SOURCE" --terminal-host-variant amf \
    --terminal-build-target "$AMF_TARGET" --stage-terminal-host "$NEW_STAGE"
```

The default install path is unchanged. Selecting AMF without the explicit
stage flag is refused even with --no-systemd; staging must specify both
the clean source and build target. Unknown mode, missing target and
cross-variant target reuse are refused. No signature or activation
authority is minted by staging. The eventual AMF runtime selection must
be made by a separately qualified enrollment/configuration and legitimate
release procedure.

ERA ARM64 verification: candidate installer shell syntax, help and negative
argument tests passed; the actual installer stage command selected the
exact previously verified AMF manifest, locked dependency graph and binary
SHA-256 a2ea03661bfee46639512133ce9f3ecc0dfae7d149b1cf7a5f64887f0f3c004c.
The repeatable `tests/installer_stage.sh` regression ran against the
clean checkpoint c07d6edc148a1a348a5e16e293d8c95ed43f9798. It confirmed
artifact and launcher SHA-256, correct variant/package and false
release/activation flags. Negative probes use disposable paths and
privilege/service/package-command refusal shims. Marker:
INSTALLER-AMF-STAGING-REGRESSION-PASS. No full installer or live systemd
execution was performed, and no live policy changed.

## Disposable opt-in CPU destination through Terminal HTTPS

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The normal AMF build is discovery-only. It refuses ZH_AMF_CPU_LAB_ROOT.
A separate staging mode compiles the synthetic cpu-lab destination into
the existing host and keeps a separate build marker. It still defaults to
discovery unless the isolated test explicitly enables the destination.
No signing, installation or release activation is performed.

From the clean source checkout, stage a separate artifact using fresh
absolute target and stage paths outside the source tree.

    python3 integrations/amf-upstream/host/scripts/stage-terminal-host.py \
        --source "$PWD" --mode amf-cpu-lab --target "$LAB_TARGET" --stage "$LAB_STAGE"

Use the same disposable native SSDB environment described above, including
AMF_V2_SOURCE, SSDB_BIN, SSDB_SHA256, AMF_PRIVATE_TEST_PARENT and
AMF_OUTER_NETNS (the original network namespace identifier). Set
AMF_STAGED_PREFIX to LAB_STAGE, AMF_HOST_BIN to the staged bin/arcum-zh-host,
and AMF_HOST_SHA256 to the verified binary_sha256 from its build receipt.
Use the previously qualified ARM64 LLM_LAB_BIN and LLM_LAB_MODEL absolute
paths on read-only mounts, including trusted loader and libraries. Run
unprivileged inside the isolated network namespace with only loopback
and the pinned offline build cache available.

    AMF_TEST_CPU=1 python3 integrations/amf-upstream/host/tests/native_host_ssdb.py

The harness provisions the disposable Terminal identity and proves default
denial first. Only the ignored test issuer writes an exact short-lived
canonical Guard grant for that Ship and pilot to the enrolled amf-lab
table. A separate disposable policy file is reread at effect checks.
The host cannot issue the grant. The application submits only prompt
and max_tokens via amf/call at https://127.0.0.1:39444/v4/mcp. The host
supplies all scope, catalogue and grant fields. The lab tests invalid
authentication, forged parameters, absent artifacts, measured output and
replay before and after restarting the staged host. The private CPU adapter
requires measured context 512, one thread and verified token accounting.
The lab does not enable a production destination, protected ZeroNative,
remote execution, a panel setting or a signing authority.

Local x86-64 checks covered both host variants, typed scope, synthetic
policy withdrawal, fail-closed preflight and Python syntax. The integrated
native HTTPS model run requires the isolated ARM64 environment. Earlier
direct model tests are separate evidence.

### ARM64 ERA stage and regression checkpoint

Exact source afc7464afb2c59e1e429743a1e9b996e946124dd, tree
28b99c0b6f35b9754f9f03e83ed6bc9c52dfef22, independently fetched on
ERA. Rust 1.89 locked offline ARM64 optimized stage succeeded with
amf-cpu-lab. Staged arcum-zh-host SHA-256
53c8e7fa5927dc4e5454f271633e62a3797c9cf504ef41e3d957bfccb2ae42c4.
The unchanged tracked launcher and TLS proxy matched their build
receipt SHA-256, respectively
038cc06d202e672c25bc206cf0b9f1952a58c7e6b9a51cecf844f6440f7867ad
and f51d23c719e873c9be7e3519081c421e0cc2224913eb964d2a069061ae8e9001.
Build receipt explicitly recorded release_signed=false and
activation_authorized=false. The separate pinned Mini Horizon V2
checkout 4b79b000835cc84a01c6c8a5a068a22e679b6ccc was verified clean.

14 host tests passed, one native issuer fixture ignored. These included
exact typed caller, policy withdrawal, and existing Terminal regression.
Advisory Clippy passed with four existing shared-code warnings; strict
Clippy is not claimed for the host crate.

The dedicated isolated native HTTPS fixture invocation was refused
before execution by the registered Fleet's command review. No
network test issued a request and no real HTTPS CPU response is
claimed. This is not a product runtime failure. Do not circumvent that
denial or treat the staged binary as approved for live use. The earlier
actual private-prompt AMF/Workload hook qualification remains separate
verified evidence. No live services, policies or panels were changed.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
