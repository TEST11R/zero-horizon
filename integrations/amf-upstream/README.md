# Node AMF upstream development checkpoint

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Terminal bridge b595c4fd6c91c3894be3b9fb8c17b23d94e83c25 and Zero Horizon consumer 099d90a013b4f023c6cb07565c3a48ff6e55fe12 use Mini Horizon V2 3874c91da70006b5d0b74a404f74b95457330626. The adapter wraps the canonical AMF port pinned to a71d5aa57d01c752aba6074050e9cb1c13415643. Each node owns its AMF. Peer transport is closed and Arcum Horizon remains the separate master AMF.

## Host setup and lifecycle

Default Terminal has no upstream. The optional [canonical host build](host/README.md) now implements an explicit discovery-only composition of the existing host, pinned to V2 4b79b000835cc84a01c6c8a5a068a22e679b6ccc; destination invocation stays closed. A trusted composition root must open SsdbCanonicalAmfPort using the enrolled connection, construct gateway::Node with the authoritative tenant and router, and supply a live Identity resolver and Destination. Install with NativeBridge::with_amf_upstream(zero_horizon_amf_upstream::upstream(node)). No tenant, session pin, Ship or pilot is accepted from request parameters. Do not log session pins. Identity must resolve the current authenticated account and active Ship membership, including revocation and expiry. Destination must enforce local policy at the point of effect. No production implementation of those authorities is provided here.

The host can drop the bridge to close its binding. Node::stop disables both authorities for directly managed instances. A fresh catalogue read is required per observation and before and after Guard authorization. The generation follows the canonical policy revision. The same revision cannot change the catalogue digest. Missing evidence, expired sessions, storage errors, inconsistent service revisions and stale pins deny the operation. A consumed nonce cannot be retried.

## Terminal JSON-RPC

Use the authenticated /v4/mcp route with the existing connector store and active Ship context. The two methods have no local connector fallback.

- amf/status takes empty params. It returns a scoped catalogue revision, digest, expiry, services and operation names. Discovery grants no rights. Guard is required per call and ANP remains closed.
- amf/call accepts service, operation, payload as an array of exact bytes, revision, digest, nonce as 16 bytes and expires as Unix seconds. The issuer must use Principal::caller() and bind the exact operation and payload digest. The request does not issue a grant. Successful results contain payload bytes.

## Verification

Run cargo test --locked and cargo clippy --locked --all-targets -- -D warnings in canonical-runtime and this crate with authenticated access to the pinned repositories. The isolated run used Rust 1.88 and local path mappings to GitHub connector sources at the exact revisions because shell Git could not authenticate. Lockfile registry versions were preserved.

Eight canonical tests and two consumer tests passed. Both crates passed strict Clippy. An extracted Terminal JSON-RPC helper test passed, and a separate focused harness exercised the helper through the consumer and real in-memory Guard. The full Terminal HTTP binary and live SSDB were not tested. The panel is not connected to the authenticated observation path. Provider launch, Arcum Auth and destination integration, remote transport and deployment remain open.

## Real caller-bound local CPU inference (ERA, 2026-12-28)

Exact source 26cb0977086a9e6c7cc3cf08e9c824c25f650f0e,
tree 8bad3752631edc581d796a7210c042213c74fd0c, independently fetched
and tested without source changes on ERA ARM64, Rust 1.89, locked offline
in an isolated network namespace. AMF typed-request source 5aa101c was
also independently verified on ERA before the capture change.

The actual pinned llama.cpp and GGUF artifacts from the AI workload
fixture were reused (binary SHA-256
aa5666db4c6d913a4394a1451c632aa77cfa19df773189bc6935872fba07d1aa;
model SHA-256
270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d).
A standalone run confirmed effective n_ctx=512, n_threads=1 and
n_predict=12 (11 evaluation runs), rather than just configured values.
The actual caller-bound test used the same pinned artifacts, fixed
synthetic prompt and exact Guard scope:

    cargo test --locked --offline --test bridge local_cpu_response -- --ignored --exact

PASS: returned a matching real 43-byte response (SHA-256
2e2a44f376902c3ae7b06c0817cf6658e4878a05b1ce51a0180c179fb2601ab5)
through the existing AMF upstream hook and receipt-bound Host OS
Workload capture. Effective runtime settings and deterministic output
were checked by the capture adapter; wrong pilot and nonce replay
were refused; terminal execution receipt and cleanup matched. This was
an authorized synthetic caller and fixed local laboratory fixture,
not a generic inference server or a live browser action.

Additional regression: 47 Zero Workload tests, five ordinary AMF
tests, strict all-target Clippy for both crates all passed. The one
opt-in model test was separately executed as above (0.17 seconds).
Evidence SHA-256:
- Real caller response test log: 23e23217d29b9ca7489d571660f061bdeeff0e4ca9a3af7849855910d3d9fdc8
- Workload regression log: 32d5fce7e80d54c9ca4273f513e8f7adf3d495c3006bedf69c2e31244cec6058
- AMF regression log: ff838117854cfbfcc073a99e68d267368357341704f168eb9e60c2f94d84cc35

No output content, logs with private paths, or model/binary is shipped.
General prompt inference, independent protected ZeroNative result
authority, operational R2D2, canonical remote ANP, 39443 browser
integration and signed live activation remain open. No production
settings or live services were modified.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Private local CPU inference qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The explicit local::Host factory requires a Host OS Workload runtime,
trusted binding, active Terminal resolver, canonical AMF port and an
independent destination policy. The policy must support repeated live
checks for one invocation. The Guard consumes its grant once. The
catalogue must publish ai.local-inference / ai.local-llm with ai.infer
as a write operation and LocalCpu::metadata_digest() as metadata.
Use this digest as the binding manifest ID. This factory is local-only
and does not activate any service, settings, provider replacement or
ZeroNative fallback.

Install the exact ARM64 b13735 llama-completion and stories260K-f32.gguf
from the AI workload evidence on a trusted immutable filesystem including
their loader and libraries. Protect the process account from other users
of the same UID. Hash checks cannot protect mutable paths against swaps.
The host supplies canonical absolute LLM_LAB_BIN and LLM_LAB_MODEL paths
to the opt-in test. SHA-256 pins and the 512 context, one CPU thread
profile are compiled into the adapter. From this directory, run

    cargo test --locked --offline --test bridge local_cpu_private_prompt -- --ignored --exact --nocapture

The test uses two synthetic caller grants with different prompts and
budgets. It prints only lengths and sampled counts. The caller supplies
only prompt (1–380 UTF-8 bytes, nonblank, no NUL) and max_tokens (1–128)
inside the typed payload. The input is framed for b13735 --file on an
inherited stdin pipe. No prompt file or argv prompt is created. Successful
results require receipt and cleanup verification, complete EOF on both
pipes, and counters from common_perf_print. Sampled tokens include a
possible end token. They are measured by subtracting prompt evaluations
from sampler accepts and checked against decode runs. Ambiguous counters,
including a one-token prompt evaluation, fail closed. The process must
complete before both the workload deadline and grant expiry. Caller text
and diagnostics must never be logged by the embedding.

Local sandbox checks covered the pipe and measurement logic and synthetic
AMF authorization tests. A successful run of the older fixed fixture
does not qualify the new private-input path.

### Native reusable private-prompt response (ERA)

Exact source 37c1a593e1b4bf311fbb587da3e5437b43001e4e, tree
c3bcc1dba3f4bf131a68d11f3cbe9d4bf976ad19, independently fetched and
tested on ERA ARM64, Rust 1.89, locked offline. Both network and mount
namespaces were private; the existing independently verified model and
binary directory was bind-mounted read-only in the disposable namespace.
No production mount or service was changed.

    cargo test --locked --offline --test bridge local_cpu_private_prompt -- --ignored --exact --nocapture

PASS: two different synthetic authorized prompts returned 27 and 36
bytes respectively, with 8 and 10 sampled tokens measured from the
actual pinned runtime, not the requested budget substituted for
measurement. Requests were conveyed via the private input pipe, and
wrong pilot and grant replay were refused. The real caller-bound result
was released through existing AMF and receipt-checked Host OS Workload.
Additional regression: 49 Workload tests, five ordinary AMF tests and
strict all-target Clippy for both crates passed. The real two-prompt
test took 0.46 seconds for the isolated test run.

This is a reusable bounded prompt path for the exact qualified local CPU
test-model profile, not arbitrary-model support, protected ZeroNative
inference, a browser or signed production activation. No prompt
or output content is published. AI work, NOT RELEASE, not independently
reviewed by a human specialist.

Evidence log SHA-256:
- Native two-prompt test: 1f326401f84a4a250f71a187ce1eadc017758dcb4ea2a98635ab07a2db461746
- Workload regression: 075b0bbbe844f1b1fe5090c58f81de7c424fd3ca6f3ce6273c670110511eade5
- AMF regression: 6ea688c113f1c6ed5da7f08f5a34be6e0ce11f3ec1b0272f41a02651c0165f6d

## Optional native Auth compiler profile

The default/external-auth integration and ordinary installer retain their existing
Rust compiler selections. The optional `native-auth`/`native-auth-rack` fixture
includes canonical Arcum Auth at exact Git revision
`3e6a50db93b90d0cf4be65fd185073a313152e52`. Its if-let match guards require
stable **Rust and Cargo 1.95.0**; the package's default `rust-version = "1.88"`
does not describe this conditional dependency. Rust 1.89 must not be made to
compile that source by patching vendored files, changing checksums, or enabling
unstable syntax.

For native Auth qualification, use the existing `scripts/test-platform-native.sh`
with `AMF_PLATFORM_NATIVE_AUTH=1`; the script now selects an already installed
exact 1.95.0 toolchain before creating its disposable fixtures. It accepts an
explicit absolute private bin directory via
`AMF_PLATFORM_NATIVE_AUTH_TOOLCHAIN_DIR=/path/to/exact/toolchain/bin`, or resolves
an already installed rustup 1.95.0 toolchain. It refuses missing/older/mixed
versions and conflicting compiler overrides. It never installs or updates
toolchains, modifies Rust defaults, contacts a network, or changes the lockfile.
The selected Cargo/Rustc apply only to this fixture process and its children.
Ordinary/external-auth staging remains unchanged.

Synthetic preflight regression command:
`python3 -IB scripts/test-native-auth-toolchain.py`.
These tests do not launch Rust, download anything or qualify the native
application. Actual native Auth compile/runtime evidence must still be recorded
separately against the exact restored dependency bytes.
